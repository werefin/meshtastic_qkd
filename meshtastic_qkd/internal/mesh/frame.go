package mesh

import (
	"bufio"
	"fmt"
	"io"
)

// Meshtastic serial stream framing, per meshtastic/firmware's StreamAPI.cpp:
//
//	byte 0:      START1 = 0x94
//	byte 1:      START2 = 0xC3
//	byte 2:      payload length, MSB
//	byte 3:      payload length, LSB
//	bytes 4..n:  protobuf payload (ToRadio when writing, FromRadio when reading)
const (
	start1         = 0x94
	start2         = 0xC3
	maxPayloadSize = 512
)

// writeFrame wraps a protobuf payload in the stream header and writes it.
func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxPayloadSize {
		return fmt.Errorf("mesh: payload of %d bytes exceeds the %d-byte maximum",
			len(payload), maxPayloadSize)
	}
	header := []byte{start1, start2, byte(len(payload) >> 8), byte(len(payload) & 0xff)}
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("mesh: writing frame header: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("mesh: writing frame payload: %w", err)
	}
	return nil
}

// frameReader resyncs on START1/START2 and yields one payload per frame,
// skipping the plain-text debug logging the firmware interleaves on the same
// port. That tolerance is deliberate: the device really does emit both.
type frameReader struct{ r *bufio.Reader }

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{r: bufio.NewReaderSize(r, 4096)}
}

func (fr *frameReader) readFrame() ([]byte, error) {
	for {
		b1, err := fr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b1 != start1 {
			continue // debug output, not a frame
		}

		b2, err := fr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b2 != start2 {
			continue // false START1 - resync
		}

		var lenBytes [2]byte
		if _, err := io.ReadFull(fr.r, lenBytes[:]); err != nil {
			return nil, err
		}
		length := int(lenBytes[0])<<8 | int(lenBytes[1])
		if length > maxPayloadSize {
			continue // corrupt length - resync on the next START1
		}

		payload := make([]byte, length)
		if _, err := io.ReadFull(fr.r, payload); err != nil {
			return nil, err
		}
		return payload, nil
	}
}
