package pb

import (
	"bytes"
	"testing"
)

// Any byte string, as a radio could send: Parse must not panic, and what it accepts must re-encode to bytes that parse the same
func FuzzParse(f *testing.F) {
	f.Add(NewWriter().Varint(1, 300).Bytes(2, []byte("payload")).Fixed32(6, 7).Fixed64(9, 1<<40).Out())
	f.Add([]byte{0x08, 0x96, 0x01})
	f.Add([]byte{0x12, 0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Fuzz(func(t *testing.T, b []byte) {
		fields, err := Parse(b)
		if err != nil {
			return
		}
		w := NewWriter()
		for _, fl := range fields {
			w.Field(fl)
		}
		again, err := Parse(w.Out())
		if err != nil || len(again) != len(fields) {
			t.Fatalf("re-encoded message does not parse back: %v", err)
		}
		for i := range fields {
			if again[i].Num != fields[i].Num || again[i].U != fields[i].U || !bytes.Equal(again[i].B, fields[i].B) {
				t.Fatalf("field %d changed in the round trip", i)
			}
		}
	})
}
