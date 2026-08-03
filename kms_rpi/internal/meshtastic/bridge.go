// Package meshtastic sends and receives raw ciphertext over a Meshtastic
// node's USB-serial Stream API, using the PRIVATE_APP port number (256) so
// it doesn't collide with any of Meshtastic's built-in apps (text
// messages, position, telemetry, etc).
//
// Field numbers below are taken directly from meshtastic/protobufs
// (meshtastic/mesh.proto: message Data, message MeshPacket, message
// ToRadio, message FromRadio) rather than guessed, since getting these
// wrong silently produces frames the firmware will discard.
package meshtastic

import (
	"fmt"
	"io"
	"sync"

	"kms-go/internal/pbwire"
)

// PortNumCiphertext carries the AES-GCM encrypted payload. It sits in the
// 256-511 "private application" range reserved by meshtastic/portnums.proto
// so it never collides with built-in apps (text messages, telemetry, etc).
//
// Note: earlier versions of this project also had a PortNumKeyControl for
// announcing key_IDs between two separate Pis (one per SAE). With a single
// Pi holding both SAE identities, that's no longer needed - the same
// process already knows the key on both sides right after fetching it via
// enc_keys, with no need to send it over the mesh at all.
const (
	PortNumCiphertext = 256
)

// BroadcastAddr is the special "to" node address meaning "send to the whole channel".
const BroadcastAddr = 0xFFFFFFFF

// DefaultHopLimit matches the firmware's own default. Packets sent with
// hop_limit 0 reach direct neighbours but are never relayed.
const DefaultHopLimit = 3

// Bridge wraps an open serial connection to one local Meshtastic node.
type Bridge struct {
	rw      io.ReadWriter
	reader  *FrameReader
	toAddr  uint32 // BroadcastAddr, or a specific node's address for a direct message
	channel uint64
	writeMu sync.Mutex // serializes frame writes so concurrent Send calls can't interleave

	idMu     sync.Mutex
	packetID uint32
}

// nextPacketID returns a non-zero, non-repeating packet ID. Nodes deduplicate
// on (from, id), so leaving it at zero risks a receiver discarding our traffic
// as an already-seen packet.
func (b *Bridge) nextPacketID() uint32 {
	b.idMu.Lock()
	defer b.idMu.Unlock()

	b.packetID++
	if b.packetID == 0 {
		b.packetID = 1
	}
	return b.packetID
}

// StartClientSession sends ToRadio.want_config_id, the handshake every
// Meshtastic client performs on connecting.
//
// This is NOT optional for receiving: the firmware's PhoneAPI holds a newly
// connected serial client in a "send nothing" state until it has seen a
// want_config_id. Sending works without it; receiving does not. Verified
// against real Wio Tracker hardware.
func (b *Bridge) StartClientSession(nonce uint32) error {
	w := pbwire.NewWriter()
	w.VarintField(3, uint64(nonce)) // ToRadio.want_config_id
	return b.SendRawToRadio(w.Bytes())
}

type Config struct {
	ToAddr  uint32 // defaults to BroadcastAddr if 0
	Channel uint64 // Meshtastic channel index, 0 = primary channel
}

func NewBridge(rw io.ReadWriter, cfg Config) *Bridge {
	if cfg.ToAddr == 0 {
		cfg.ToAddr = BroadcastAddr
	}
	return &Bridge{
		rw:      rw,
		reader:  NewFrameReader(rw),
		toAddr:  cfg.ToAddr,
		channel: cfg.Channel,
	}
}

// Send wraps payload in a Data(portNum)->MeshPacket->ToRadio chain and
// writes it as one framed packet. Use PortNumCiphertext for encrypted app
// data, PortNumKeyControl for plaintext key_ID announcements.
func (b *Bridge) Send(portNum uint64, payload []byte) error {
	data := encodeData(portNum, payload)
	packet := encodeMeshPacket(b.toAddr, uint32(b.channel), b.nextPacketID(), data)
	toRadio := encodeToRadio(packet)

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return WriteFrame(b.rw, toRadio)
}

// SendTo is like Send, but overrides the destination node address instead
// of using the bridge's configured default (normally BroadcastAddr). This
// is needed for admin messages, which must target a specific node (e.g.
// the locally-connected node's own address) rather than the whole channel.
func (b *Bridge) SendTo(to uint32, portNum uint64, payload []byte) error {
	data := encodeData(portNum, payload)
	packet := encodeMeshPacket(to, uint32(b.channel), b.nextPacketID(), data)
	toRadio := encodeToRadio(packet)

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return WriteFrame(b.rw, toRadio)
}

// SendRawToRadio writes an already-encoded ToRadio protobuf directly,
// bypassing the Data/MeshPacket wrapping. Needed for ToRadio oneof
// variants that aren't a mesh packet at all - e.g. want_config_id, which
// is field 3 directly on ToRadio.
func (b *Bridge) SendRawToRadio(toRadioBytes []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return WriteFrame(b.rw, toRadioBytes)
}

// ReceiveLoop blocks reading frames and calls onPacket(portNum, payload)
// for every decodable Data packet, regardless of port. The caller
// dispatches on portNum (PortNumCiphertext vs meshadmin.PortNumAdmin) and
// ignores anything else (node info, telemetry, text messages, etc).
//
// onOtherFrame (may be nil) is called with the raw FromRadio frame bytes
// whenever a frame ISN'T a decodable Data packet - e.g. FromRadio.my_info,
// which isn't wrapped in a MeshPacket like Data traffic. This package
// deliberately doesn't know about meshadmin/MyNodeInfo itself (that would
// invert the transport/protocol layering); callers that need to parse
// those frames do so with meshadmin.ParseMyNodeInfo.
//
// Returns when the underlying reader errors (e.g. serial port closed).
func (b *Bridge) ReceiveLoop(onPacket func(portNum uint64, payload []byte), onOtherFrame func(frame []byte)) error {
	for {
		frame, err := b.reader.ReadFrame()
		if err != nil {
			return fmt.Errorf("meshtastic: reading frame: %w", err)
		}

		portNum, payload, ok := decodeFromRadioData(frame)
		if !ok {
			if onOtherFrame != nil {
				onOtherFrame(frame)
			}
			continue
		}
		onPacket(portNum, payload)
	}
}

// ---------------------------------------------------------------------
// Encoding: Data -> MeshPacket -> ToRadio
// ---------------------------------------------------------------------

// encodeData builds meshtastic.Data{ portnum: 1, payload: 2 }.
func encodeData(portNum uint64, payload []byte) []byte {
	w := pbwire.NewWriter()
	w.VarintField(1, portNum)
	w.BytesField(2, payload)
	return w.Bytes()
}

// encodeMeshPacket builds meshtastic.MeshPacket{ to: 2, channel: 3,
// decoded: 4, id: 6, hop_limit: 9 }. "from" (field 1) is left unset - the
// firmware fills in the sending node's own address.
//
// id and hop_limit are set because the reference Python client sets them on
// every packet (mesh_interface.py, _sendPacket). Leaving them zero produces
// packets the firmware accepts but that behave unlike normal client traffic:
// hop_limit 0 is never relayed, and a constant id interferes with the
// (from, id) deduplication receivers perform.
func encodeMeshPacket(to uint32, channel uint32, id uint32, decodedData []byte) []byte {
	w := pbwire.NewWriter()
	w.Fixed32Field(2, to)
	w.VarintField(3, uint64(channel))
	w.BytesField(4, decodedData) // oneof payload_variant: decoded = 4
	w.Fixed32Field(6, id)
	w.VarintField(9, DefaultHopLimit)
	return w.Bytes()
}

// encodeToRadio builds meshtastic.ToRadio{ packet: 1 }.
func encodeToRadio(meshPacket []byte) []byte {
	w := pbwire.NewWriter()
	w.BytesField(1, meshPacket)
	return w.Bytes()
}

// ---------------------------------------------------------------------
// Decoding: FromRadio -> MeshPacket -> Data
// ---------------------------------------------------------------------

// decodeFromRadioData parses a raw FromRadio frame and, if it contains a
// MeshPacket with a decoded Data payload, returns that Data's portnum and
// payload. ok is false for any frame that isn't a decodable Data packet
// (e.g. node info, config, or an encrypted packet we can't read anyway).
func decodeFromRadioData(frame []byte) (portNum uint64, payload []byte, ok bool) {
	fromRadioFields, err := pbwire.Parse(frame)
	if err != nil {
		return 0, nil, false
	}
	packetField, found := pbwire.First(fromRadioFields, 2) // FromRadio.packet = 2
	if !found || packetField.Type != pbwire.WireBytes {
		return 0, nil, false
	}

	meshPacketFields, err := pbwire.Parse(packetField.Raw)
	if err != nil {
		return 0, nil, false
	}
	decodedField, found := pbwire.First(meshPacketFields, 4) // MeshPacket.decoded = 4
	if !found || decodedField.Type != pbwire.WireBytes {
		return 0, nil, false // likely an "encrypted" packet (field 5) we have no channel key for
	}

	dataFields, err := pbwire.Parse(decodedField.Raw)
	if err != nil {
		return 0, nil, false
	}
	portField, found := pbwire.First(dataFields, 1) // Data.portnum = 1
	if !found {
		return 0, nil, false
	}
	payloadField, found := pbwire.First(dataFields, 2) // Data.payload = 2
	if !found || payloadField.Type != pbwire.WireBytes {
		return 0, nil, false
	}

	return portField.AsVarint(), payloadField.Raw, true
}
