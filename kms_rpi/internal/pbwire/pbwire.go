// Package pbwire implements just enough of the protobuf wire format to
// build and parse the small set of Meshtastic messages this project needs
// (Data, MeshPacket, ToRadio, FromRadio), without depending on protoc or
// the google.golang.org/protobuf module (kept dependency-free on purpose
// so this builds on a Pi with no internet access).
//
// Wire format reference: https://protobuf.dev/programming-guides/encoding/
package pbwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	WireVarint  = 0
	WireFixed64 = 1
	WireBytes   = 2
	WireFixed32 = 5
)

// ---------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------

// Writer builds up a protobuf message body field by field.
type Writer struct {
	buf bytes.Buffer
}

func NewWriter() *Writer { return &Writer{} }

func (w *Writer) Bytes() []byte { return w.buf.Bytes() }

func (w *Writer) writeVarint(v uint64) {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	w.buf.Write(tmp[:n])
}

func (w *Writer) writeTag(fieldNum int, wireType int) {
	w.writeVarint(uint64(fieldNum)<<3 | uint64(wireType))
}

// VarintField writes a varint-typed field (int32/uint32/bool/enum).
func (w *Writer) VarintField(fieldNum int, value uint64) {
	w.writeTag(fieldNum, WireVarint)
	w.writeVarint(value)
}

// Fixed32Field writes a fixed32-typed field (fixed32/sfixed32, little-endian).
func (w *Writer) Fixed32Field(fieldNum int, value uint32) {
	w.writeTag(fieldNum, WireFixed32)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], value)
	w.buf.Write(tmp[:])
}

// BytesField writes a length-delimited field (bytes/string/embedded message).
func (w *Writer) BytesField(fieldNum int, data []byte) {
	w.writeTag(fieldNum, WireBytes)
	w.writeVarint(uint64(len(data)))
	w.buf.Write(data)
}

// ---------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------

// Field is one decoded (fieldNum, wireType, rawValue) triple.
// For WireVarint, Raw holds the decoded value re-encoded as 8 bytes (LE) for convenience via AsVarint().
// For WireBytes, Raw holds the payload bytes directly.
// For WireFixed32, Raw holds the 4 raw bytes.
type Field struct {
	Num    int
	Type   int
	varint uint64
	Raw    []byte
}

func (f Field) AsVarint() uint64 { return f.varint }

// Parse walks a protobuf message body and returns every top-level field found.
// It does not validate against a schema; callers pick out the fields they
// expect by number, which is sufficient for this project's narrow use.
func Parse(data []byte) ([]Field, error) {
	var fields []Field
	i := 0
	for i < len(data) {
		tag, n := binary.Uvarint(data[i:])
		if n <= 0 {
			return nil, errors.New("pbwire: malformed tag")
		}
		i += n
		fieldNum := int(tag >> 3)
		wireType := int(tag & 0x7)

		switch wireType {
		case WireVarint:
			v, n := binary.Uvarint(data[i:])
			if n <= 0 {
				return nil, errors.New("pbwire: malformed varint")
			}
			i += n
			fields = append(fields, Field{Num: fieldNum, Type: wireType, varint: v})
		case WireFixed64:
			if i+8 > len(data) {
				return nil, errors.New("pbwire: truncated fixed64")
			}
			fields = append(fields, Field{Num: fieldNum, Type: wireType, Raw: data[i : i+8]})
			i += 8
		case WireBytes:
			l, n := binary.Uvarint(data[i:])
			if n <= 0 {
				return nil, errors.New("pbwire: malformed length")
			}
			i += n
			if i+int(l) > len(data) {
				return nil, errors.New("pbwire: truncated bytes field")
			}
			fields = append(fields, Field{Num: fieldNum, Type: wireType, Raw: data[i : i+int(l)]})
			i += int(l)
		case WireFixed32:
			if i+4 > len(data) {
				return nil, errors.New("pbwire: truncated fixed32")
			}
			fields = append(fields, Field{Num: fieldNum, Type: wireType, Raw: data[i : i+4]})
			i += 4
		default:
			return nil, fmt.Errorf("pbwire: unsupported wire type %d", wireType)
		}
	}
	return fields, nil
}

// First returns the first field with the given number, if any.
func First(fields []Field, num int) (Field, bool) {
	for _, f := range fields {
		if f.Num == num {
			return f, true
		}
	}
	return Field{}, false
}
