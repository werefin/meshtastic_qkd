// Package meshtastic carries ciphertext over a node's USB serial Stream API,
// on the PRIVATE_APP port 256 so it cannot collide with built-in apps
package meshtastic

import (
	"fmt"
	"io"
	"sync"

	"kms-go/internal/pbwire"
)

// PortNumCiphertext carries the AES-GCM encrypted payload
const (
	PortNumCiphertext = 256
)

// BroadcastAddr is the special "to" node address meaning "send to the whole channel"
const BroadcastAddr = 0xFFFFFFFF

// DefaultHopLimit matches the firmware's default; hop_limit 0 reaches direct
// neighbours but is never relayed
const DefaultHopLimit = 3

// Bridge wraps an open serial connection to one local Meshtastic node
type Bridge struct {
	rw      io.ReadWriter
	reader  *FrameReader
	toAddr  uint32 // BroadcastAddr, or a specific node's address for a direct message
	channel uint64
	writeMu sync.Mutex // serializes frame writes so concurrent Send calls can't interleave

	idMu     sync.Mutex
	packetID uint32
}

// nextPacketID returns a non-zero, non-repeating ID. Nodes deduplicate on
// (from, id), so a constant id risks receivers discarding our traffic
func (b *Bridge) nextPacketID() uint32 {
	b.idMu.Lock()
	defer b.idMu.Unlock()

	b.packetID++
	if b.packetID == 0 {
		b.packetID = 1
	}
	return b.packetID
}

// StartClientSession sends want_config_id. NOT optional for receiving: the
// firmware streams nothing to a client until it sees one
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

// Send wraps payload in a Data(portNum)->MeshPacket->ToRadio chain and writes
// it as one framed packet
func (b *Bridge) Send(portNum uint64, payload []byte) error {
	data := encodeData(portNum, payload)
	packet := encodeMeshPacket(b.toAddr, uint32(b.channel), b.nextPacketID(), data)
	toRadio := encodeToRadio(packet)

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return WriteFrame(b.rw, toRadio)
}

// SendTo is like Send, but overrides the destination node address instead of
// using the bridge's configured default (normally BroadcastAddr)
func (b *Bridge) SendTo(to uint32, portNum uint64, payload []byte) error {
	data := encodeData(portNum, payload)
	packet := encodeMeshPacket(to, uint32(b.channel), b.nextPacketID(), data)
	toRadio := encodeToRadio(packet)

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return WriteFrame(b.rw, toRadio)
}

// SendRawToRadio writes an already-encoded ToRadio protobuf directly,
// bypassing the Data/MeshPacket wrapping
func (b *Bridge) SendRawToRadio(toRadioBytes []byte) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return WriteFrame(b.rw, toRadioBytes)
}

// ReceiveLoop blocks reading frames and calls onPacket(portNum, payload) for
// every decodable Data packet, regardless of port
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

// encodeData builds meshtastic.Data{ portnum: 1, payload: 2 }
func encodeData(portNum uint64, payload []byte) []byte {
	w := pbwire.NewWriter()
	w.VarintField(1, portNum)
	w.BytesField(2, payload)
	return w.Bytes()
}

// encodeMeshPacket leaves "from" unset - the firmware fills it in. id and
// hop_limit are set because the reference Python client sets them on every packet
func encodeMeshPacket(to uint32, channel uint32, id uint32, decodedData []byte) []byte {
	w := pbwire.NewWriter()
	w.Fixed32Field(2, to)
	w.VarintField(3, uint64(channel))
	w.BytesField(4, decodedData) // oneof payload_variant: decoded = 4
	w.Fixed32Field(6, id)
	w.VarintField(9, DefaultHopLimit)
	return w.Bytes()
}

// encodeToRadio builds meshtastic.ToRadio{ packet: 1 }
func encodeToRadio(meshPacket []byte) []byte {
	w := pbwire.NewWriter()
	w.BytesField(1, meshPacket)
	return w.Bytes()
}

// ---------------------------------------------------------------------
// Decoding: FromRadio -> MeshPacket -> Data

// decodeFromRadioData parses a raw FromRadio frame and, if it contains a
// MeshPacket with a decoded Data payload, returns that Data's portnum and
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
