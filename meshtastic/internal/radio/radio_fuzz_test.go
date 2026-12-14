package radio

import (
	"bytes"
	"testing"

	"meshtastic_qkd/meshtastic/internal/pb"
)

// Raw serial bytes, debug text and frames mixed: the frame reader must never panic or return a frame larger than the limit
func FuzzFrameReader(f *testing.F) {
	frame, _ := encodeFrame(pb.NewWriter().Varint(7, 69420).Out())
	f.Add(append([]byte("INFO boot\r\n"), frame...))
	f.Add([]byte{start1, start2, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr := newFrameReader(bytes.NewReader(b))
		for {
			p, err := fr.next()
			if err != nil {
				return
			}
			if len(p) > maxPayload {
				t.Fatalf("frame of %d bytes", len(p))
			}
		}
	})
}

// Any FromRadio payload: parsing must not panic, and a channel it accepts must take a new key and still parse
func FuzzFromRadio(f *testing.F) {
	ch := pb.NewWriter().Varint(1, 0).Bytes(2, pb.NewWriter().Bytes(2, []byte{1}).Bytes(3, []byte("qkd")).Out()).Varint(3, 1).Out()
	f.Add(pb.NewWriter().Bytes(fromRadioChannel, ch).Out())
	f.Add(pb.NewWriter().Bytes(fromRadioMyInfo, pb.NewWriter().Varint(1, 0x1234).Varint(8, 3).Out()).Out())
	f.Add(pb.NewWriter().Bytes(fromRadioPacket, encodeMeshPacket(1, 0, 9, 3, encodeData(PortQKD, []byte("x"), true))).Out())
	key := bytes.Repeat([]byte{7}, 32)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseFromRadio(b)
		if err != nil {
			return
		}
		parseLoRa(m.inner)
		var e Exposure
		parseExposure(m.inner, &e)
		parseFirmwareVersion(m.inner)
		parseRoutingError(m.packet.payload)
		parseAdminChannel(m.packet.payload)
		c, err := parseChannel(m.inner)
		if err != nil {
			return
		}
		raw, err := c.Rewrite(key, "qkd", RoleSecondary)
		if err != nil {
			return
		}
		back, err := parseChannel(raw)
		if err != nil || !bytes.Equal(back.PSK, key) {
			t.Fatalf("rewritten channel does not hold the key: %v", err)
		}
	})
}
