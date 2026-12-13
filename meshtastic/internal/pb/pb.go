// Package pb is the protobuf wire format, only as much as the Meshtastic serial API needs, with no code generation and no dependencies
//
// Unknown fields parse like any other and re-encode byte for byte, which is what lets a channel be rewritten with only its PSK changed
package pb

import (
	"encoding/binary"
	"fmt"
)

const (
	TypeVarint  = 0
	TypeFixed64 = 1
	TypeBytes   = 2
	TypeFixed32 = 5
)

type Field struct {
	Num  int
	Type int
	U    uint64 // varint, fixed32 and fixed64 values
	B    []byte // length-delimited value, aliases the parsed buffer
}

func (f Field) Bool() bool { return f.U != 0 }

// Parse returns a message's top-level fields in wire order
func Parse(buf []byte) ([]Field, error) {
	var fields []Field
	for len(buf) > 0 {
		tag, n := binary.Uvarint(buf)
		if n <= 0 {
			return nil, fmt.Errorf("pb: malformed tag")
		}
		buf = buf[n:]
		f := Field{Num: int(tag >> 3), Type: int(tag & 7)}
		if f.Num == 0 {
			return nil, fmt.Errorf("pb: field number 0")
		}

		switch f.Type {
		case TypeVarint:
			v, n := binary.Uvarint(buf)
			if n <= 0 {
				return nil, fmt.Errorf("pb: malformed varint in field %d", f.Num)
			}
			f.U = v
			buf = buf[n:]
		case TypeFixed64:
			if len(buf) < 8 {
				return nil, fmt.Errorf("pb: truncated fixed64 in field %d", f.Num)
			}
			f.U = binary.LittleEndian.Uint64(buf)
			buf = buf[8:]
		case TypeBytes:
			l, n := binary.Uvarint(buf)
			if n <= 0 {
				return nil, fmt.Errorf("pb: malformed length in field %d", f.Num)
			}
			buf = buf[n:]
			if uint64(len(buf)) < l {
				return nil, fmt.Errorf("pb: field %d claims %d bytes, %d remain", f.Num, l, len(buf))
			}
			f.B = buf[:l:l]
			buf = buf[l:]
		case TypeFixed32:
			if len(buf) < 4 {
				return nil, fmt.Errorf("pb: truncated fixed32 in field %d", f.Num)
			}
			f.U = uint64(binary.LittleEndian.Uint32(buf))
			buf = buf[4:]
		default:
			return nil, fmt.Errorf("pb: unsupported wire type %d in field %d", f.Type, f.Num)
		}
		fields = append(fields, f)
	}
	return fields, nil
}

// First returns the first occurrence of field num
func First(fields []Field, num int) (Field, bool) {
	for _, f := range fields {
		if f.Num == num {
			return f, true
		}
	}
	return Field{}, false
}

// Writer appends fields; methods chain so small messages build in one expression
type Writer struct{ buf []byte }

func NewWriter() *Writer { return &Writer{} }

func (w *Writer) tag(num, typ int) {
	w.buf = binary.AppendUvarint(w.buf, uint64(num)<<3|uint64(typ))
}

func (w *Writer) Varint(num int, v uint64) *Writer {
	w.tag(num, TypeVarint)
	w.buf = binary.AppendUvarint(w.buf, v)
	return w
}

func (w *Writer) Bool(num int, v bool) *Writer {
	if v {
		return w.Varint(num, 1)
	}
	return w.Varint(num, 0)
}

func (w *Writer) Bytes(num int, b []byte) *Writer {
	w.tag(num, TypeBytes)
	w.buf = binary.AppendUvarint(w.buf, uint64(len(b)))
	w.buf = append(w.buf, b...)
	return w
}

func (w *Writer) Fixed32(num int, v uint32) *Writer {
	w.tag(num, TypeFixed32)
	w.buf = binary.LittleEndian.AppendUint32(w.buf, v)
	return w
}

func (w *Writer) Fixed64(num int, v uint64) *Writer {
	w.tag(num, TypeFixed64)
	w.buf = binary.LittleEndian.AppendUint64(w.buf, v)
	return w
}

// Field re-encodes a parsed field unchanged
func (w *Writer) Field(f Field) *Writer {
	switch f.Type {
	case TypeVarint:
		return w.Varint(f.Num, f.U)
	case TypeFixed64:
		return w.Fixed64(f.Num, f.U)
	case TypeBytes:
		return w.Bytes(f.Num, f.B)
	case TypeFixed32:
		return w.Fixed32(f.Num, uint32(f.U))
	}
	return w
}

func (w *Writer) Out() []byte { return w.buf }
