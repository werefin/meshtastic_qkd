package meshtastic

import (
	"bufio"
	"fmt"
	"io"
)

// Meshtastic serial stream framing, confirmed against
// meshtastic/firmware src/mesh/StreamAPI.cpp and the reference python
// implementation's stream_interface.py:
//
//	byte 0: START1 = 0x94
//	byte 1: START2 = 0xC3
//	byte 2: length MSB
//	byte 3: length LSB
//	bytes 4..4+len: protobuf payload (ToRadio when writing, FromRadio when reading)
//
// Max payload size is 512 bytes; anything larger is treated as corruption.
const (
	start1         = 0x94
	start2         = 0xC3
	headerLen      = 4
	maxPayloadSize = 512
)

// WriteFrame wraps a protobuf-encoded payload in the START1/START2 header
// and writes it to w.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxPayloadSize {
		return fmt.Errorf("meshtastic: payload of %d bytes exceeds max %d", len(payload), maxPayloadSize)
	}
	header := []byte{
		start1,
		start2,
		byte(len(payload) >> 8),
		byte(len(payload) & 0xff),
	}
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("meshtastic: writing frame header: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("meshtastic: writing frame payload: %w", err)
	}
	return nil
}

// FrameReader resyncs on START1/START2 and yields payload bytes for each
// valid frame it finds, ignoring stray debug-log bytes the device may emit
// outside of framed packets (this mirrors the reference implementation's
// behavior of treating non-START1 bytes as debug output).
type FrameReader struct {
	r *bufio.Reader
}

func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{r: bufio.NewReaderSize(r, 4096)}
}

// ReadFrame blocks until a complete, valid frame is read and returns its
// payload. It silently skips bytes that aren't part of a valid START1/START2
// header, matching the device's own tolerance for interleaved debug output.
func (fr *FrameReader) ReadFrame() ([]byte, error) {
	for {
		b1, err := fr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b1 != start1 {
			continue // debug/log byte, ignore
		}

		b2, err := fr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b2 != start2 {
			continue // false START1, resync
		}

		lenBytes := make([]byte, 2)
		if _, err := io.ReadFull(fr.r, lenBytes); err != nil {
			return nil, err
		}
		length := int(lenBytes[0])<<8 | int(lenBytes[1])
		if length > maxPayloadSize {
			continue // corrupted length, resync by looking for the next START1
		}

		payload := make([]byte, length)
		if _, err := io.ReadFull(fr.r, payload); err != nil {
			return nil, err
		}
		return payload, nil
	}
}
