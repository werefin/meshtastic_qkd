package mesh

import (
	"bytes"
	"testing"
)

// asFromRadio re-wraps an encoded MeshPacket as a FromRadio message, so a
// packet we encoded for transmission can be fed back through the receive
// path. ToRadio.packet is field 1; FromRadio.packet is field 2.
func asFromRadio(meshPacket []byte) []byte {
	w := newWriter()
	w.bytesField(2, meshPacket)
	return w.bytes()
}

// TestSendReceiveRoundTrip runs a payload through the full encode path and
// back out the decode path: Data -> MeshPacket -> frame -> FromRadio -> Data.
func TestSendReceiveRoundTrip(t *testing.T) {
	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01}

	var wire bytes.Buffer
	bridge := NewBridge(&wire, Config{Channel: 0})
	if err := bridge.Send(PortNumCiphertext, payload); err != nil {
		t.Fatalf("Send: %v", err)
	}

	// Unwrap the stream frame the bridge wrote.
	fr := newFrameReader(bytes.NewReader(wire.Bytes()))
	toRadio, err := fr.readFrame()
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}

	fields, err := parse(toRadio)
	if err != nil {
		t.Fatalf("parsing ToRadio: %v", err)
	}
	packet, ok := firstField(fields, 1) // ToRadio.packet
	if !ok {
		t.Fatal("ToRadio has no packet field")
	}

	gotPort, gotPayload, ok := decodeFromRadioData(asFromRadio(packet.Raw))
	if !ok {
		t.Fatal("decodeFromRadioData rejected a packet we just encoded")
	}
	if gotPort != PortNumCiphertext {
		t.Fatalf("portnum: got %d, want %d", gotPort, PortNumCiphertext)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("payload: got %x, want %x", gotPayload, payload)
	}
}

// The firmware interleaves plain-text debug logging with framed packets on
// the same port, so the reader must skip it rather than desync.
func TestFrameReaderSkipsDebugOutput(t *testing.T) {
	var wire bytes.Buffer
	wire.WriteString("INFO | Radio init complete\n")
	if err := writeFrame(&wire, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}

	got, err := newFrameReader(bytes.NewReader(wire.Bytes())).readFrame()
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if !bytes.Equal(got, []byte{0x01, 0x02, 0x03}) {
		t.Fatalf("got %x after debug output", got)
	}
}

// StartClientSession must emit ToRadio.want_config_id (field 3) - without it
// the firmware never streams FromRadio packets back to us.
func TestStartClientSessionSendsWantConfig(t *testing.T) {
	var wire bytes.Buffer
	bridge := NewBridge(&wire, Config{})
	if err := bridge.StartClientSession(12345); err != nil {
		t.Fatalf("StartClientSession: %v", err)
	}

	frame, err := newFrameReader(bytes.NewReader(wire.Bytes())).readFrame()
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	fields, err := parse(frame)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	f, ok := firstField(fields, 3)
	if !ok {
		t.Fatal("no want_config_id field in the handshake")
	}
	if f.Varint != 12345 {
		t.Fatalf("want_config_id: got %d, want 12345", f.Varint)
	}
}

// Every outgoing packet must carry a non-zero id and a hop_limit, matching
// what the reference Python client sends. A packet missing them is accepted
// by the firmware but does not behave like normal client traffic.
func TestSentPacketsCarryIDAndHopLimit(t *testing.T) {
	var wire bytes.Buffer
	bridge := NewBridge(&wire, Config{})

	seen := make(map[uint64]bool)
	for i := 0; i < 3; i++ {
		if err := bridge.Send(PortNumCiphertext, []byte{byte(i)}); err != nil {
			t.Fatalf("Send: %v", err)
		}
	}

	fr := newFrameReader(bytes.NewReader(wire.Bytes()))
	for i := 0; i < 3; i++ {
		frame, err := fr.readFrame()
		if err != nil {
			t.Fatalf("readFrame %d: %v", i, err)
		}
		toRadio, err := parse(frame)
		if err != nil {
			t.Fatalf("parse ToRadio: %v", err)
		}
		packetField, ok := firstField(toRadio, 1)
		if !ok {
			t.Fatal("no ToRadio.packet")
		}
		packet, err := parse(packetField.Raw)
		if err != nil {
			t.Fatalf("parse MeshPacket: %v", err)
		}

		id, ok := firstField(packet, 6)
		if !ok {
			t.Fatal("MeshPacket has no id")
		}
		if id.Varint == 0 {
			t.Fatal("MeshPacket id is zero")
		}
		if seen[id.Varint] {
			t.Fatalf("packet id %d reused", id.Varint)
		}
		seen[id.Varint] = true

		hop, ok := firstField(packet, 9)
		if !ok {
			t.Fatal("MeshPacket has no hop_limit")
		}
		if hop.Varint != DefaultHopLimit {
			t.Fatalf("hop_limit: got %d, want %d", hop.Varint, DefaultHopLimit)
		}
	}
}

// Packets encrypted under a channel key we don't hold arrive as MeshPacket
// field 5 rather than a decoded Data, and must simply be ignored.
func TestEncryptedPacketIsIgnored(t *testing.T) {
	inner := newWriter()
	inner.fixed32Field(2, BroadcastAddr)          // MeshPacket.to
	inner.bytesField(5, []byte{0xAA, 0xBB, 0xCC}) // MeshPacket.encrypted
	if _, _, ok := decodeFromRadioData(asFromRadio(inner.bytes())); ok {
		t.Fatal("an undecryptable packet was reported as decoded Data")
	}
}
