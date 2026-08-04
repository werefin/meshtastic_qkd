// Package qkdpool reads a key pool: qkd_keys.csv rows of key_ID,key_b64 where each value is "enc:" + base64(nonce || AES-GCM(.pool_key, key_b64))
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

// Default pool layout, shared by every command so they cannot disagree about which cursor file they are advancing
const (
	DefaultCSV     = "keys/qkd_keys.csv"
	DefaultPoolKey = "keys/.pool_key"
	DefaultState   = "state/pool_cursor.json"
)

// nonceLen and keyLen are fixed by the wrapping scheme and by AES-256
const (
	nonceLen = 12
	keyLen   = 32
)

// maxKeyIDLen bounds an identifier that downstream code embeds in shell assignments and HTML
const maxKeyIDLen = 128

// safeKeyID accepts only characters that cannot break out of a shell single quote or an HTML attribute, which is where key_IDs end up
func safeKeyID(id string) bool {
	if id == "" || len(id) > maxKeyIDLen {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}

// Key is one QKD key: ID the key management system knows it by, and its raw bytes
type Key struct {
	ID    string
	Bytes []byte
}

// Pool is a loaded, unwrapped key pool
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

// Load unwraps the whole pool up front, so a malformed or mis-keyed file fails immediately rather than when a key is first needed
func Load(cfg Config) (*Pool, error) {
	poolKey, err := loadPoolKey(cfg.PoolKeyPath)
	if err != nil {
		return nil, err
	}

	// Built once and reused for every row, rebuilding it per row costs a GHASH table each time, which dominates the load on a Pi
	gcm, err := newGCM(poolKey)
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
	r.ReuseRecord = true // safe because every retained field is cloned below

	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("qkdpool: reading CSV header from %s: %w", cfg.CSVPath, err)
	}
	idCol, keyCol, err := findColumns(header)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: %w (header was %v)", err, header)
	}

	sizeHint := estimateRows(cfg.CSVPath)
	p := &Pool{
		keys:      make([]Key, 0, sizeHint),
		byID:      make(map[string]Key, sizeHint),
		statePath: cfg.StatePath,
	}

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

		// encoding/csv returns fields as slices of one per-record string, so a retained ID would pin the whole record including ciphertext text
		id := strings.Clone(strings.TrimSpace(rec[idCol]))
		stored := strings.TrimSpace(rec[keyCol])
		if id == "" || stored == "" {
			continue
		}
		if !safeKeyID(id) {
			return nil, fmt.Errorf("qkdpool: %s line %d: key_ID %q contains characters outside "+
				"[A-Za-z0-9._:-] or is longer than %d bytes", cfg.CSVPath, line, id, maxKeyIDLen)
		}

		raw, err := unwrapRow(stored, id, gcm)
		if err != nil {
			return nil, fmt.Errorf("qkdpool: %s line %d (key_ID %s): %w", cfg.CSVPath, line, id, err)
		}
		if len(raw) != keyLen {
			return nil, fmt.Errorf("qkdpool: %s line %d (key_ID %s): unwrapped to %d bytes, "+
				"expected %d for AES-256", cfg.CSVPath, line, id, len(raw), keyLen)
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

// Next returns the next unused key and advances the cursor, so a key is never handed out twice across runs
func (p *Pool) Next() (Key, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.nextIndex >= len(p.keys) {
		return Key{}, fmt.Errorf("qkdpool: all %d keys in the pool have been used --> "+
			"add more keys, or delete the state file to start over", len(p.keys))
	}
	k := p.keys[p.nextIndex]
	p.nextIndex++
	p.saveIndex()
	return k, nil
}

// ByID looks a key up without consuming anything
func (p *Pool) ByID(id string) (Key, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	k, ok := p.byID[id]
	if !ok {
		return Key{}, fmt.Errorf("qkdpool: no key with key_ID %q in this pool", id)
	}
	return k, nil
}

// Total and Remaining report pool usage
func (p *Pool) Total() int { return len(p.keys) }

func (p *Pool) Remaining() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.keys) - p.nextIndex
}

// Unwrapping

func unwrapRow(stored, keyID string, gcm cipher.AEAD) ([]byte, error) {
	// plain pools: value is just the key's base64
	if !strings.HasPrefix(stored, "enc:") {
		return base64.StdEncoding.DecodeString(stored)
	}

	blob, err := base64.StdEncoding.DecodeString(stored[len("enc:"):])
	if err != nil {
		return nil, fmt.Errorf("base64-decoding the wrapped blob: %w", err)
	}

	innerB64, err := unwrap(blob, gcm, keyID)
	if err != nil {
		return nil, err
	}

	// wrapped plaintext is the original key's base64, so it needs decoding a second time to reach the raw bytes
	raw, err := base64.StdEncoding.DecodeString(string(innerB64))
	if err != nil {
		return nil, fmt.Errorf("unwrapped value is not valid base64: %w", err)
	}
	return raw, nil
}

func unwrap(blob []byte, gcm cipher.AEAD, keyID string) ([]byte, error) {
	if len(blob) < nonceLen {
		return nil, fmt.Errorf("wrapped blob is %d bytes, too short for a %d-byte nonce",
			len(blob), nonceLen)
	}
	nonce, ct := blob[:nonceLen], blob[nonceLen:]

	// Newer pools bind each row to its key_ID via the AAD, older ones use none
	if pt, err := gcm.Open(nil, nonce, ct, []byte(keyID)); err == nil {
		return pt, nil
	}
	if pt, err := gcm.Open(nil, nonce, ct, nil); err == nil {
		return pt, nil
	}
	return nil, fmt.Errorf("AES-GCM decryption failed with and without key_ID binding --> " +
		"pool key does not match this CSV (are they from the same machine?)")
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: pool key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: AES-GCM setup: %w", err)
	}
	return gcm, nil
}

// loadPoolKey reads .pool_key: one line of base64, or 32 raw bytes in older exports
func loadPoolKey(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("qkdpool: a pool key path is required to unwrap a wrapped pool")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("qkdpool: reading pool key %s: %w", path, err)
	}
	if key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(key) == keyLen {
		return key, nil
	}
	if len(raw) == keyLen {
		return raw, nil // legacy raw-bytes format
	}
	return nil, fmt.Errorf("qkdpool: %s is not a 256-bit pool key (got %d bytes, "+
		"expected base64 text decoding to %d bytes)", path, len(raw), keyLen)
}

// estimateRows guesses row count from file size so the slice and map are allocated once --> wrong guess costs nothing but a resize
func estimateRows(path string) int {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	const avgRowBytes = 139
	return int(info.Size() / avgRowBytes)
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

// Cursor persistence

func (p *Pool) loadIndex() int {
	if p.statePath == "" {
		return 0
	}
	data, err := os.ReadFile(p.statePath)
	if err != nil {
		return 0 // no state yet --> start at the top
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
