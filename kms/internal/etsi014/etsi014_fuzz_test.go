package etsi014

import (
	"encoding/json"
	"testing"
)

// A box's answer, malformed or hostile: checking it must not panic, and what passes must be exactly the keys asked for, at full length
func FuzzKeysFrom(f *testing.F) {
	f.Add([]byte(`{"keys":[{"key_ID":"6f1c3b2a-9d4e-4f00-8a11-0123456789ab","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}`))
	f.Add([]byte(`{"keys":[{"key_ID":"a","key":"!!"},{"key_ID":"a","key":""}]}`))
	c := &Client{cfg: Config{KeyBits: 256}}
	want := []string{"6f1c3b2a-9d4e-4f00-8a11-0123456789ab"}
	f.Fuzz(func(t *testing.T, b []byte) {
		var resp keysResponse
		if json.Unmarshal(b, &resp) != nil {
			return
		}
		keys, err := c.keysFrom(resp, 1, want)
		if err != nil {
			return
		}
		if len(keys) != 1 || keys[0].ID != want[0] || len(keys[0].Bytes) != 32 {
			t.Fatalf("accepted %+v", keys)
		}
	})
}
