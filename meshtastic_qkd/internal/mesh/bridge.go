// Package mesh talks to one Meshtastic node over its USB serial Stream API:
// framing, the Data/MeshPacket/ToRadio protobuf chain, and the client
// handshake.
//
// Meshtastic protobuf field numbers used below, from meshtastic/protobufs:
//
//	Data.portnum          = 1     Data.payload    = 2
//	MeshPacket.to         = 2     MeshPacket.channel = 3   MeshPacket.decoded = 4
//	ToRadio.packet        = 1     ToRadio.want_config_id   = 3
//	FromRadio.packet      = 2     FromRadio.my_info        = 3
package mesh

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// PortNumCiphertext carries our AES-256-GCM payloads. 256-511 is the
// "private application" range in meshtastic/portnums.proto, so it cannot
// collide with built-in apps (text messages, position, telemetry).
const PortNumCiphertext = 256

// BroadcastAddr means "everyone on this channel".
const BroadcastAddr = 0xFFFFFFFF

// DefaultHopLimit matches the firmware's own default. A packet sent with
// hop_limit 0 reaches direct neighbours but is never relayed, so anything
// beyond a two-node bench setup needs this set.
const DefaultHopLimit = 3

// Bridge is one open connection to one local Wio Tracker.
type Bridge struct {
	rw       io.ReadWriter
	reader   *frameReader
	toAddr   uint32
	channel  uint32
	hopLimit uint32
	writeMu  sync.Mutex // serializes writes so concurrent sends can't interleave frames

	idMu     sync.Mutex
	packetID uint32
}

type Config struct {
	ToAddr   uint32 // 0 means broadcast
	Channel  uint32 // channel index; 0 = primary
	HopLimit uint32 // 0 means DefaultHopLimit
}

func NewBridge(rw io.ReadWriter, cfg Config) *Bridge {
	if cfg.ToAddr == 0 {
		cfg.ToAddr = BroadcastAddr
	}
	if cfg.HopLimit == 0 {
		cfg.HopLimit = DefaultHopLimit
	}
	return &Bridge{
		rw:       rw,
		reader:   newFrameReader(rw),
		toAddr:   cfg.ToAddr,
		channel:  cfg.Channel,
		hopLimit: cfg.HopLimit,
		// Start packet IDs somewhere unpredictable so a restart doesn't reuse
		// the IDs of packets still in other nodes' dedup windows.
		packetID: uint32(time.Now().UnixNano()),
	}
}

// StartClientSession sends ToRadio.want_config_id, the handshake every
// Meshtastic client performs on connecting.
//
// This is NOT optional for receiving. The firmware's PhoneAPI holds a newly
// connected serial client in a "send nothing" state and only begins streaming
// FromRadio packets once it has seen a want_config_id. Sending works without
// it; receiving does not. Call this right after opening the port, before
// starting ReceiveLoop.
func (b *Bridge) StartClientSession(nonce uint32) error {
	w := newWriter()
	w.varintField(3, uint64(nonce)) // ToRadio.want_config_id
	return b.sendFrame(w.bytes())
}

// Send wraps payload in Data -> MeshPacket -> ToRadio and writes one frame.
func (b *Bridge) Send(portNum uint64, payload []byte) error {
	data := encodeData(portNum, payload)
	packet := encodeMeshPacket(b.toAddr, b.channel, b.hopLimit, b.nextPacketID(), data)

	w := newWriter()
	w.bytesField(1, packet) // ToRadio.packet
	return b.sendFrame(w.bytes())
}

// nextPacketID returns a non-zero packet ID. The firmware and other nodes use
// (from, id) to deduplicate, so every packet needs its own - leaving it at
// zero risks a receiver discarding our traffic as an already-seen packet.
func (b *Bridge) nextPacketID() uint32 {
	b.idMu.Lock()
	defer b.idMu.Unlock()

	b.packetID++
	if b.packetID == 0 {
		b.packetID = 1
	}
	return b.packetID
}

func (b *Bridge) sendFrame(frame []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return writeFrame(b.rw, frame)
}

// ReceiveLoop blocks, calling onPacket for every decodable Data packet it
// reads, whatever the port. The caller filters on portNum. It returns when
// the underlying port errors (e.g. the device is unplugged).
//
// onOtherFrame, if non-nil, is called with the raw FromRadio bytes of every
// frame that ISN'T a decodable Data packet - my_info, config, telemetry, or a
// packet encrypted under a channel key we don't hold. Normal operation
// ignores those, but seeing them is the difference between "the firmware is
// talking to us and the message never arrived" and "the firmware is telling
// us nothing at all", so debugging needs them.
func (b *Bridge) ReceiveLoop(onPacket func(portNum uint64, payload []byte), onOtherFrame func(frame []byte)) error {
	for {
		frame, err := b.reader.readFrame()
		if err != nil {
			return fmt.Errorf("mesh: reading frame: %w", err)
		}
		if portNum, payload, ok := decodeFromRadioData(frame); ok {
			onPacket(portNum, payload)
			continue
		}
		if onOtherFrame != nil {
			onOtherFrame(frame)
		}
	}
}

// FrameSummary describes a FromRadio frame by its top-level field number,
// which is enough to tell config traffic from packets while debugging.
// FromRadio: packet=2, my_info=3, node_info=4, config=5, log_record=6,
// config_complete_id=7, channel=10.
func FrameSummary(frame []byte) string {
	fields, err := parse(frame)
	if err != nil {
		return fmt.Sprintf("unparseable frame (%d bytes)", len(frame))
	}
	if len(fields) == 0 {
		return "empty frame"
	}

	switch fields[0].Number {
	case 2:
		return "packet (encrypted, or not a Data payload)"
	case 3:
		return "my_info"
	case 4:
		return "node_info"
	case 5:
		return "config"
	case 6:
		return "log_record"
	case 7:
		return "config_complete_id"
	case 10:
		return "channel"
	default:
		return fmt.Sprintf("FromRadio field %d", fields[0].Number)
	}
}

// ---------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------

func encodeData(portNum uint64, payload []byte) []byte {
	w := newWriter()
	w.varintField(1, portNum) // Data.portnum
	w.bytesField(2, payload)  // Data.payload
	return w.bytes()
}

// encodeMeshPacket leaves "from" (field 1) unset - the firmware fills in the
// sending node's own address.
//
// id and hop_limit are set explicitly because the reference Python client
// sets them on every packet it sends (mesh_interface.py, _sendPacket): id so
// the packet can be tracked and deduplicated, hop_limit from the node's LoRa
// config. Leaving them at zero produces a packet the firmware will accept but
// that behaves differently from anything a normal client emits.
func encodeMeshPacket(to, channel, hopLimit, id uint32, data []byte) []byte {
	w := newWriter()
	w.fixed32Field(2, to)              // MeshPacket.to      (fixed32)
	w.varintField(3, uint64(channel))  // MeshPacket.channel (uint32)
	w.bytesField(4, data)              // MeshPacket.decoded
	w.fixed32Field(6, id)              // MeshPacket.id      (fixed32)
	w.varintField(9, uint64(hopLimit)) // MeshPacket.hop_limit (uint32)
	return w.bytes()
}

// ---------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------

// decodeFromRadioData pulls the portnum and payload out of a FromRadio frame
// that carries a decoded Data packet. ok is false for every other frame type.
func decodeFromRadioData(frame []byte) (portNum uint64, payload []byte, ok bool) {
	fromRadio, err := parse(frame)
	if err != nil {
		return 0, nil, false
	}
	packet, found := firstField(fromRadio, 2) // FromRadio.packet
	if !found || packet.WireType != wireBytes {
		return 0, nil, false
	}

	meshPacket, err := parse(packet.Raw)
	if err != nil {
		return 0, nil, false
	}
	decoded, found := firstField(meshPacket, 4) // MeshPacket.decoded
	if !found || decoded.WireType != wireBytes {
		// Field 5 (encrypted) instead: a packet for a channel key we lack.
		return 0, nil, false
	}

	data, err := parse(decoded.Raw)
	if err != nil {
		return 0, nil, false
	}
	port, found := firstField(data, 1) // Data.portnum
	if !found {
		return 0, nil, false
	}
	body, found := firstField(data, 2) // Data.payload
	if !found || body.WireType != wireBytes {
		return 0, nil, false
	}

	return port.Varint, body.Raw, true
}
