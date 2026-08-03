// Minimal protobuf wire-format encoder/decoder - just enough for the handful
// of Meshtastic messages this starter needs, with no external dependencies so
// it builds on a Pi with no module proxy access.
//
// Wire types used here: 0 = varint, 2 = length-delimited, 5 = fixed32.
package mesh

import (
	"encoding/binary"
	"fmt"
)

const (
	wireVarint  = 0
	wireBytes   = 2
	wireFixed32 = 5
)

// ---------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------

type writer struct{ buf []byte }

func newWriter() *writer { return &writer{} }

func (w *writer) tag(field int, wireType byte) {
	w.varint(uint64(field)<<3 | uint64(wireType))
}

func (w *writer) varint(v uint64) {
	var scratch [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(scratch[:], v)
	w.buf = append(w.buf, scratch[:n]...)
}

func (w *writer) varintField(field int, v uint64) {
	w.tag(field, wireVarint)
	w.varint(v)
}

func (w *writer) bytesField(field int, b []byte) {
	w.tag(field, wireBytes)
	w.varint(uint64(len(b)))
	w.buf = append(w.buf, b...)
}

func (w *writer) fixed32Field(field int, v uint32) {
	w.tag(field, wireFixed32)
	var scratch [4]byte
	binary.LittleEndian.PutUint32(scratch[:], v)
	w.buf = append(w.buf, scratch[:]...)
}

func (w *writer) bytes() []byte { return w.buf }

// ---------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------

type field struct {
	Number   int
	WireType byte
	Varint   uint64 // set for wire type 0 and 5
	Raw      []byte // set for wire type 2
}

// parse walks a protobuf message and returns its top-level fields. Unknown
// fields are returned like any other rather than being an error, which is
// what lets this ignore the parts of Meshtastic's messages it doesn't model.
func parse(buf []byte) ([]field, error) {
	var fields []field

	for len(buf) > 0 {
		tag, n := binary.Uvarint(buf)
		if n <= 0 {
			return nil, fmt.Errorf("pbwire: malformed field tag")
		}
		buf = buf[n:]

		f := field{Number: int(tag >> 3), WireType: byte(tag & 0x7)}

		switch f.WireType {
		case wireVarint:
			v, n := binary.Uvarint(buf)
			if n <= 0 {
				return nil, fmt.Errorf("pbwire: malformed varint in field %d", f.Number)
			}
			f.Varint = v
			buf = buf[n:]

		case wireBytes:
			length, n := binary.Uvarint(buf)
			if n <= 0 {
				return nil, fmt.Errorf("pbwire: malformed length in field %d", f.Number)
			}
			buf = buf[n:]
			if uint64(len(buf)) < length {
				return nil, fmt.Errorf("pbwire: field %d claims %d bytes but only %d remain",
					f.Number, length, len(buf))
			}
			f.Raw = buf[:length]
			buf = buf[length:]

		case wireFixed32:
			if len(buf) < 4 {
				return nil, fmt.Errorf("pbwire: truncated fixed32 in field %d", f.Number)
			}
			f.Varint = uint64(binary.LittleEndian.Uint32(buf[:4]))
			buf = buf[4:]

		case 1: // fixed64 - not used here, but must be skipped correctly
			if len(buf) < 8 {
				return nil, fmt.Errorf("pbwire: truncated fixed64 in field %d", f.Number)
			}
			f.Varint = binary.LittleEndian.Uint64(buf[:8])
			buf = buf[8:]

		default:
			return nil, fmt.Errorf("pbwire: unsupported wire type %d in field %d", f.WireType, f.Number)
		}

		fields = append(fields, f)
	}

	return fields, nil
}

func firstField(fields []field, number int) (field, bool) {
	for _, f := range fields {
		if f.Number == number {
			return f, true
		}
	}
	return field{}, false
}
