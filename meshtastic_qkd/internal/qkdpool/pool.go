// Package qkdpool reads QKD keys out of an skQCI key pool: the
// keys/qkd_keys.csv file written by skQCI's app.py, plus the machine-local
// keys/.pool_key wrapping key that protects it at rest.
//
// Format (skQCI app.py, _wrap_key/_unwrap_key):
//
//	CSV columns:  key_ID,key_b64
//	each value:   "enc:" + base64( nonce(12) || AES-256-GCM(pool_key, key_b64) )
//	inner value:  the original key's base64 text, which decodes to the raw key
//
// The AES-GCM additional-authenticated-data is the row's key_ID in current
// skQCI versions, and empty in pools written before that binding was added.
// Both are accepted; see unwrap.
//
// This package only ever READS the pool file. The one thing it writes is its
// own cursor (which row to use next), to a separate state file.
package qkdpool

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Key is one QKD key: the ID the QKD system knows it by, and its raw bytes.
type Key struct {
	ID    string
	Bytes []byte
}

// Pool is a loaded, unwrapped skQCI key pool.
type Pool struct {
	mu        sync.Mutex
	keys      []Key
	byID      map[string]Key
	nextIndex int
	statePath string
}

type Config struct {
	CSVPath     string // keys/qkd_keys.csv
	PoolKeyPath string // keys/.pool_key
	StatePath   string // where to remember which row is next; "" disables persistence
}

type persistedState struct {
	NextIndex int `json:"next_index"`
}

// Load reads and unwraps the entire pool up front, so a malformed or
// mis-keyed file fails immediately and loudly rather than at the moment you
// try to use a key.
func Load(cfg Config) (*Pool, error) {
	poolKey, err := loadPoolKey(cfg.PoolKeyPath)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(cfg.CSVPath)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: opening %s: %w", cfg.CSVPath, err)
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.TrimLeadingSpace = true

	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("qkdpool: reading CSV header from %s: %w", cfg.CSVPath, err)
	}
	idCol, keyCol, err := findColumns(header)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: %w (header was %v)", err, header)
	}

	p := &Pool{byID: make(map[string]Key), statePath: cfg.StatePath}

	line := 1
	for {
		rec, err := r.Read()
		if err != nil {
			break // EOF or trailing blank line
		}
		line++
		if len(rec) <= idCol || len(rec) <= keyCol {
			return nil, fmt.Errorf("qkdpool: %s line %d has too few columns", cfg.CSVPath, line)
		}

		id := strings.TrimSpace(rec[idCol])
		stored := strings.TrimSpace(rec[keyCol])
		if id == "" || stored == "" {
			continue
		}

		raw, err := unwrapRow(stored, id, poolKey)
		if err != nil {
			return nil, fmt.Errorf("qkdpool: %s line %d (key_ID %s): %w", cfg.CSVPath, line, id, err)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("qkdpool: %s line %d (key_ID %s): unwrapped to %d bytes, "+
				"expected 32 for AES-256", cfg.CSVPath, line, id, len(raw))
		}

		k := Key{ID: id, Bytes: raw}
		if _, dup := p.byID[id]; dup {
			return nil, fmt.Errorf("qkdpool: %s line %d: duplicate key_ID %q", cfg.CSVPath, line, id)
		}
		p.keys = append(p.keys, k)
		p.byID[id] = k
	}

	if len(p.keys) == 0 {
		return nil, fmt.Errorf("qkdpool: %s contained no usable key rows", cfg.CSVPath)
	}

	p.nextIndex = p.loadIndex()
	return p, nil
}

// Next returns the next not-yet-used key and advances the cursor, so a key is
// never handed out twice across runs. This is the "give me a fresh key" call.
func (p *Pool) Next() (Key, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.nextIndex >= len(p.keys) {
		return Key{}, fmt.Errorf("qkdpool: all %d keys in the pool have been used - "+
			"fetch more from the KME, or delete the state file to start over", len(p.keys))
	}
	k := p.keys[p.nextIndex]
	p.nextIndex++
	p.saveIndex()
	return k, nil
}

// ByID looks a key up without consuming anything - used when both sides need
// the same key and one of them already knows its ID.
func (p *Pool) ByID(id string) (Key, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	k, ok := p.byID[id]
	if !ok {
		return Key{}, fmt.Errorf("qkdpool: no key with key_ID %q in this pool "+
			"(already consumed by skQCI and moved to the archive?)", id)
	}
	return k, nil
}

// Total and Remaining report pool usage, for the status line the tools print.
func (p *Pool) Total() int { return len(p.keys) }

func (p *Pool) Remaining() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.keys) - p.nextIndex
}

// ---------------------------------------------------------------------
// Unwrapping
// ---------------------------------------------------------------------

func unwrapRow(stored, keyID string, poolKey []byte) ([]byte, error) {
	// Plain (unwrapped) pools: the value is just the key's base64.
	if !strings.HasPrefix(stored, "enc:") {
		return base64.StdEncoding.DecodeString(stored)
	}

	blob, err := base64.StdEncoding.DecodeString(stored[len("enc:"):])
	if err != nil {
		return nil, fmt.Errorf("base64-decoding the wrapped blob: %w", err)
	}

	innerB64, err := unwrap(blob, poolKey, keyID)
	if err != nil {
		return nil, err
	}

	// The wrapped plaintext is the ORIGINAL key's base64 text, so it needs
	// decoding a second time to reach the raw key bytes.
	raw, err := base64.StdEncoding.DecodeString(string(innerB64))
	if err != nil {
		return nil, fmt.Errorf("unwrapped value is not valid base64: %w", err)
	}
	return raw, nil
}

func unwrap(blob, poolKey []byte, keyID string) ([]byte, error) {
	if len(blob) < 12 {
		return nil, fmt.Errorf("wrapped blob is %d bytes, too short for a 12-byte nonce", len(blob))
	}
	nonce, ct := blob[:12], blob[12:]

	block, err := aes.NewCipher(poolKey)
	if err != nil {
		return nil, fmt.Errorf("pool key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM setup: %w", err)
	}

	// Current skQCI binds each row to its key_ID via the AAD.
	if pt, err := gcm.Open(nil, nonce, ct, []byte(keyID)); err == nil {
		return pt, nil
	}
	// Pools written before that binding existed used no AAD.
	if pt, err := gcm.Open(nil, nonce, ct, nil); err == nil {
		return pt, nil
	}
	return nil, fmt.Errorf("AES-GCM decryption failed with and without key_ID binding - " +
		"the .pool_key does not match this CSV (are they from the same machine?)")
}

// loadPoolKey reads keys/.pool_key, which skQCI writes as one line of base64
// (older versions wrote 32 raw bytes).
func loadPoolKey(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("qkdpool: a pool key path is required to unwrap an skQCI pool")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: reading pool key %s: %w", path, err)
	}
	if key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(key) == 32 {
		return key, nil
	}
	if len(raw) == 32 {
		return raw, nil // legacy raw-bytes format
	}
	return nil, fmt.Errorf("qkdpool: %s is not a 256-bit pool key (got %d bytes, "+
		"expected base64 text decoding to 32 bytes)", path, len(raw))
}

func findColumns(header []string) (idCol, keyCol int, err error) {
	idCol, keyCol = -1, -1
	for i, col := range header {
		switch strings.ToLower(strings.TrimSpace(col)) {
		case "key_id", "keyid", "id":
			idCol = i
		case "key_b64", "key", "key_base64", "value":
			keyCol = i
		}
	}
	if idCol == -1 || keyCol == -1 {
		return 0, 0, fmt.Errorf("expected columns key_ID and key_b64")
	}
	return idCol, keyCol, nil
}

// ---------------------------------------------------------------------
// Cursor persistence
// ---------------------------------------------------------------------

func (p *Pool) loadIndex() int {
	if p.statePath == "" {
		return 0
	}
	data, err := os.ReadFile(p.statePath)
	if err != nil {
		return 0 // no state yet - start at the top
	}
	var s persistedState
	if err := json.Unmarshal(data, &s); err != nil || s.NextIndex < 0 || s.NextIndex > len(p.keys) {
		return 0
	}
	return s.NextIndex
}

func (p *Pool) saveIndex() {
	if p.statePath == "" {
		return
	}
	data, err := json.Marshal(persistedState{NextIndex: p.nextIndex})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p.statePath), 0o700)
	_ = os.WriteFile(p.statePath, data, 0o600)
}
