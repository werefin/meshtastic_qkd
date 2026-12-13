package radio

import (
	"bufio"
	"fmt"
	"io"
)

// Stream framing from the firmware's StreamAPI.cpp: 0x94 0xC3 <len MSB> <len LSB> <protobuf>
const (
	start1     = 0x94
	start2     = 0xC3
	maxPayload = 512
)

func encodeFrame(payload []byte) ([]byte, error) {
	if len(payload) > maxPayload {
		return nil, fmt.Errorf("radio: frame of %d bytes exceeds %d", len(payload), maxPayload)
	}
	out := make([]byte, 0, 4+len(payload))
	out = append(out, start1, start2, byte(len(payload)>>8), byte(len(payload)))
	return append(out, payload...), nil
}

// frameReader resyncs on the start bytes, skipping the plain-text debug log the firmware interleaves on the same port
type frameReader struct{ r *bufio.Reader }

func newFrameReader(r io.Reader) *frameReader { return &frameReader{r: bufio.NewReaderSize(r, 4096)} }

func (fr *frameReader) next() ([]byte, error) {
	for {
		b, err := fr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != start1 {
			continue
		}
		b, err = fr.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != start2 {
			continue
		}
		var l [2]byte
		if _, err := io.ReadFull(fr.r, l[:]); err != nil {
			return nil, err
		}
		n := int(l[0])<<8 | int(l[1])
		if n > maxPayload {
			continue
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(fr.r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
}
