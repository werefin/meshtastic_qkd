package qkdpool

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// wrap reproduces skQCI's _wrap_key: AES-256-GCM over the key's base64 text,
// stored as "enc:" + base64(nonce || ciphertext || tag). aad is the row's
// key_ID in current skQCI, and empty in pools written before that binding.
func wrap(t *testing.T, poolKey []byte, keyB64, aad string) string {
	t.Helper()

	block, err := aes.NewCipher(poolKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}

	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}

	var extra []byte
	if aad != "" {
		extra = []byte(aad)
	}
	blob := gcm.Seal(nonce, nonce, []byte(keyB64), extra)
	return "enc:" + base64.StdEncoding.EncodeToString(blob)
}

// writePool builds a synthetic skQCI pool on disk and returns the directory
// plus the raw keys it contains, in row order.
func writePool(t *testing.T, aad bool) (dir string, poolKey []byte, want [][]byte) {
	t.Helper()
	dir = t.TempDir()

	poolKey = make([]byte, 32)
	for i := range poolKey {
		poolKey[i] = byte(200 - i)
	}
	if err := os.WriteFile(filepath.Join(dir, ".pool_key"),
		[]byte(base64.StdEncoding.EncodeToString(poolKey)+"\n"), 0o600); err != nil {
		t.Fatalf("writing pool key: %v", err)
	}

	csv := "key_ID,key_b64\n"
	for i := 0; i < 3; i++ {
		raw := make([]byte, 32)
		for j := range raw {
			raw[j] = byte(i*32 + j)
		}
		want = append(want, raw)

		id := fmt.Sprintf("key-%03d", i)
		aadVal := ""
		if aad {
			aadVal = id
		}
		csv += fmt.Sprintf("%s,%s\n", id, wrap(t, poolKey, base64.StdEncoding.EncodeToString(raw), aadVal))
	}
	if err := os.WriteFile(filepath.Join(dir, "qkd_keys.csv"), []byte(csv), 0o600); err != nil {
		t.Fatalf("writing pool csv: %v", err)
	}

	return dir, poolKey, want
}

func load(t *testing.T, dir string) *Pool {
	t.Helper()
	p, err := Load(Config{
		CSVPath:     filepath.Join(dir, "qkd_keys.csv"),
		PoolKeyPath: filepath.Join(dir, ".pool_key"),
		StatePath:   filepath.Join(dir, "state", "cursor.json"),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return p
}

// Both wrapping generations must unwrap: current skQCI binds the AAD to the
// key_ID, older pools used none.
func TestUnwrapBothWrappingGenerations(t *testing.T) {
	for _, tc := range []struct {
		name string
		aad  bool
	}{
		{"AAD bound to key_ID", true},
		{"no AAD (pre-binding pool)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, want := writePool(t, tc.aad)
			p := load(t, dir)

			if p.Total() != len(want) {
				t.Fatalf("loaded %d keys, want %d", p.Total(), len(want))
			}
			for i := range want {
				k, err := p.Next()
				if err != nil {
					t.Fatalf("Next: %v", err)
				}
				if len(k.Bytes) != 32 {
					t.Fatalf("key %d unwrapped to %d bytes, want 32", i, len(k.Bytes))
				}
				if string(k.Bytes) != string(want[i]) {
					t.Fatalf("key %d does not match what was wrapped", i)
				}
			}
		})
	}
}

// The cursor must survive a restart, or a rerun would hand out a key that has
// already been used.
func TestCursorPersistsAcrossReload(t *testing.T) {
	dir, _, want := writePool(t, true)

	first, err := load(t, dir).Next()
	if err != nil {
		t.Fatalf("first Next: %v", err)
	}
	if string(first.Bytes) != string(want[0]) {
		t.Fatal("first call did not return the first row")
	}

	reopened := load(t, dir)
	if got := reopened.Remaining(); got != len(want)-1 {
		t.Fatalf("after reload, %d keys remaining, want %d", got, len(want)-1)
	}

	second, err := reopened.Next()
	if err != nil {
		t.Fatalf("second Next: %v", err)
	}
	if string(second.Bytes) == string(first.Bytes) {
		t.Fatal("the same key was handed out twice across a restart")
	}
	if string(second.Bytes) != string(want[1]) {
		t.Fatal("second call did not return the second row")
	}
}

// ByID is how both sides land on the same key without consuming anything.
func TestByIDDoesNotConsume(t *testing.T) {
	dir, _, want := writePool(t, true)
	p := load(t, dir)

	before := p.Remaining()
	k, err := p.ByID("key-002")
	if err != nil {
		t.Fatalf("ByID: %v", err)
	}
	if string(k.Bytes) != string(want[2]) {
		t.Fatal("ByID returned the wrong key")
	}
	if p.Remaining() != before {
		t.Fatal("ByID consumed a key")
	}

	if _, err := p.ByID("nope"); err == nil {
		t.Fatal("ByID accepted an unknown key_ID")
	}
}

// A pool key from a different machine must fail loudly, not yield garbage.
func TestWrongPoolKeyFails(t *testing.T) {
	dir, _, _ := writePool(t, true)

	wrong := make([]byte, 32) // all zeros - not the key the pool was wrapped with
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, ".pool_key"),
		[]byte(base64.StdEncoding.EncodeToString(wrong)+"\n"), 0o600); err != nil {
		t.Fatalf("writing pool key: %v", err)
	}

	_, err := Load(Config{
		CSVPath:     filepath.Join(dir, "qkd_keys.csv"),
		PoolKeyPath: filepath.Join(other, ".pool_key"),
	})
	if err == nil {
		t.Fatal("a mismatched pool key was accepted")
	}
}

func TestExhaustedPoolErrors(t *testing.T) {
	dir, _, want := writePool(t, true)
	p := load(t, dir)

	for range want {
		if _, err := p.Next(); err != nil {
			t.Fatalf("Next: %v", err)
		}
	}
	if _, err := p.Next(); err == nil {
		t.Fatal("an exhausted pool kept handing out keys")
	}
}
