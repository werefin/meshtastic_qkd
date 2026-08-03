// csvsource.go implements KeySource backed by a static CSV file of
// pre-generated QKD keys, for demos/testing where you have a batch of
// keys exported from your QKD system rather than a live ETSI 014 endpoint
// to poll.
//
// Expected CSV format (header row required, column order doesn't matter):
//
//	key_id,key
//	k001,base64-or-hex-encoded-32-byte-key
//	k002,base64-or-hex-encoded-32-byte-key
//	...
//
// Column name matching is case-insensitive and tries a few common
// spellings: "key_id"/"id"/"keyid" for the ID column, and
// "key"/"key_base64"/"key_hex"/"value" for the key material column.
//
// With ONE shared CSV (the common case for this project): construct a
// single *CSVKeySource and use it as BOTH Alice's and Bob's KeySource.
// Alice's GetNewKey() consumes rows sequentially (advancing and
// persisting an index so restarts don't reuse keys); Bob's GetKeyByID()
// just looks a key up by ID anywhere in the file, mirroring how dec_keys
// works against a master's enc_keys pick in real ETSI 014.
package qkdbox

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type csvRow struct {
	KeyID  string
	KeyB64 string // always normalized to base64 internally, regardless of source encoding
}

// CSVKeySource implements KeySource by reading from a static CSV file
// loaded once at startup. Safe for concurrent use (e.g. shared between
// Alice's and Bob's KMS logic in the single-Pi design).
type CSVKeySource struct {
	mu        sync.Mutex
	rows      []csvRow
	byID      map[string]csvRow
	nextIndex int
	statePath string // persists nextIndex across restarts, empty = no persistence
}

// CSVConfig configures how to load and interpret the CSV.
type CSVConfig struct {
	Path      string
	Encoding  string // "base64" (default) or "hex"
	StatePath string // optional: file to persist "next unused row" index across restarts

	// ValuePrefix, if non-empty, is stripped from the start of each row's
	// key value before decoding - e.g. "enc:" if your export tags every
	// value that way. Empty means no prefix expected/stripped.
	ValuePrefix string

	// PoolKeyPath, if set, enables real unwrapping matching skQCI's
	// app.py _wrap_key/_unwrap_key scheme: the value (after ValuePrefix
	// is stripped and base64-decoded) is nonce(12 bytes) + AES-256-GCM
	// ciphertext+tag, AAD-bound to the row's key_ID. Decrypting yields
	// the ORIGINAL key's base64 string, which is then base64-decoded
	// once more to get the raw key bytes. PoolKeyPath points to a file
	// containing the 32-byte wrapping key, base64-encoded (skQCI's
	// keys/.pool_key format).
	PoolKeyPath string

	// AllowAnyLength skips the 16/32-byte (AES128/AES256) length check.
	// Use this ONLY for testing the CSV parsing pipeline itself (column
	// detection, prefix stripping, ID lookups) against wrapped/encrypted
	// blobs you haven't set up unwrapping for yet. Do NOT enable this for
	// production key material.
	AllowAnyLength bool
}

// loadPoolKey reads a skQCI-style .pool_key file: a single base64-encoded
// 32-byte AES key, optionally with trailing whitespace/newline.
func loadPoolKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading pool key file %s: %w", path, err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("pool key file %s isn't valid base64: %w", path, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("pool key file %s decoded to %d bytes, expected 32", path, len(key))
	}
	return key, nil
}

// unwrapEncBlob reverses skQCI's _wrap_key: blob is nonce(12) || ciphertext+tag,
// AES-256-GCM, AAD bound to keyID (with a fallback to no-AAD for older pools
// that were encrypted before AAD binding was added - mirrors app.py's
// try/except in _unwrap_key). The decrypted plaintext is the ORIGINAL key's
// base64 string (not the raw key bytes) - skQCI wraps the base64 text, not
// the decoded bytes, so callers must base64-decode the result once more.
func unwrapEncBlob(blob []byte, poolKey []byte, keyID string) ([]byte, error) {
	if len(blob) < 12 {
		return nil, fmt.Errorf("wrapped blob too short (%d bytes) to contain a 12-byte nonce", len(blob))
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

	plaintext, err := gcm.Open(nil, nonce, ct, []byte(keyID))
	if err == nil {
		return plaintext, nil
	}
	// Fallback: pre-AAD pools (encrypted before key_ID binding existed).
	plaintext, err2 := gcm.Open(nil, nonce, ct, nil)
	if err2 == nil {
		return plaintext, nil
	}
	return nil, fmt.Errorf("AES-GCM decrypt failed both with AAD=key_ID (%v) and without AAD (%v)", err, err2)
}

func LoadCSVKeySource(cfg CSVConfig) (*CSVKeySource, error) {
	f, err := os.Open(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("qkdbox: opening CSV %s: %w", cfg.Path, err)
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.TrimLeadingSpace = true
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("qkdbox: reading CSV header from %s: %w", cfg.Path, err)
	}

	idCol, keyCol, err := findColumns(header)
	if err != nil {
		return nil, fmt.Errorf("qkdbox: %w (header was: %v)", err, header)
	}

	encoding := strings.ToLower(cfg.Encoding)
	if encoding == "" {
		encoding = "base64"
	}
	if encoding != "base64" && encoding != "hex" {
		return nil, fmt.Errorf("qkdbox: CSV encoding must be \"base64\" or \"hex\", got %q", cfg.Encoding)
	}

	var poolKey []byte
	if cfg.PoolKeyPath != "" {
		poolKey, err = loadPoolKey(cfg.PoolKeyPath)
		if err != nil {
			return nil, fmt.Errorf("qkdbox: %w", err)
		}
	}

	src := &CSVKeySource{
		byID:      make(map[string]csvRow),
		statePath: cfg.StatePath,
	}

	lineNum := 1 // header was line 1
	for {
		record, err := r.Read()
		if err != nil {
			break // io.EOF or a trailing blank line - either way, stop
		}
		lineNum++
		if len(record) <= idCol || len(record) <= keyCol {
			return nil, fmt.Errorf("qkdbox: CSV line %d has too few columns", lineNum)
		}

		keyID := strings.TrimSpace(record[idCol])
		rawKey := strings.TrimSpace(record[keyCol])
		if keyID == "" || rawKey == "" {
			continue // skip blank rows
		}

		if cfg.ValuePrefix != "" {
			if !strings.HasPrefix(rawKey, cfg.ValuePrefix) {
				return nil, fmt.Errorf("qkdbox: CSV line %d: value for %s doesn't start with expected prefix %q", lineNum, keyID, cfg.ValuePrefix)
			}
			rawKey = rawKey[len(cfg.ValuePrefix):]
		}

		var keyBytes []byte
		if poolKey != nil {
			// Real skQCI unwrap: base64-decode the blob, AES-256-GCM
			// decrypt (AAD=key_ID) to get the ORIGINAL key's base64
			// string, then base64-decode that to get the raw key.
			blob, err := base64.StdEncoding.DecodeString(rawKey)
			if err != nil {
				return nil, fmt.Errorf("qkdbox: CSV line %d: base64-decoding wrapped blob for %s: %w", lineNum, keyID, err)
			}
			innerB64, err := unwrapEncBlob(blob, poolKey, keyID)
			if err != nil {
				return nil, fmt.Errorf("qkdbox: CSV line %d: unwrapping key for %s: %w", lineNum, keyID, err)
			}
			keyBytes, err = base64.StdEncoding.DecodeString(string(innerB64))
			if err != nil {
				return nil, fmt.Errorf("qkdbox: CSV line %d: unwrapped value for %s isn't valid base64: %w", lineNum, keyID, err)
			}
		} else {
			keyBytes, err = decodeKey(rawKey, encoding)
			if err != nil {
				return nil, fmt.Errorf("qkdbox: CSV line %d: decoding key for %s: %w", lineNum, keyID, err)
			}
		}

		if !cfg.AllowAnyLength && len(keyBytes) != 16 && len(keyBytes) != 32 {
			return nil, fmt.Errorf("qkdbox: CSV line %d: key for %s is %d bytes, expected 16 or 32 (got a %d-bit value) - if this is wrapped/encrypted key material rather than a raw key, set PoolKeyPath (if it's skQCI-wrapped) or AllowAnyLength to test parsing only", lineNum, keyID, len(keyBytes), len(keyBytes)*8)
		}

		row := csvRow{KeyID: keyID, KeyB64: base64.StdEncoding.EncodeToString(keyBytes)}
		if _, dup := src.byID[keyID]; dup {
			return nil, fmt.Errorf("qkdbox: CSV line %d: duplicate key_id %q", lineNum, keyID)
		}
		src.rows = append(src.rows, row)
		src.byID[keyID] = row
	}

	if len(src.rows) == 0 {
		return nil, fmt.Errorf("qkdbox: CSV %s had no usable key rows", cfg.Path)
	}

	src.nextIndex = src.loadPersistedIndex()
	return src, nil
}

func findColumns(header []string) (idCol, keyCol int, err error) {
	idCol, keyCol = -1, -1
	idNames := map[string]bool{"key_id": true, "id": true, "keyid": true}
	keyNames := map[string]bool{"key": true, "key_base64": true, "key_b64": true, "key_hex": true, "value": true}

	for i, col := range header {
		norm := strings.ToLower(strings.TrimSpace(col))
		if idNames[norm] {
			idCol = i
		}
		if keyNames[norm] {
			keyCol = i
		}
	}
	if idCol == -1 {
		return 0, 0, fmt.Errorf("couldn't find an ID column (expected one of: key_id, id, keyid)")
	}
	if keyCol == -1 {
		return 0, 0, fmt.Errorf("couldn't find a key column (expected one of: key, key_base64, key_hex, value)")
	}
	return idCol, keyCol, nil
}

func decodeKey(raw, encoding string) ([]byte, error) {
	switch encoding {
	case "hex":
		return hex.DecodeString(raw)
	default: // base64
		return base64.StdEncoding.DecodeString(raw)
	}
}

// GetNewKey returns the next not-yet-used row, advancing (and persisting)
// the internal cursor. Mirrors the "master" side of ETSI 014's enc_keys.
func (s *CSVKeySource) GetNewKey(numberOfKeys int) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.nextIndex >= len(s.rows) {
		return Key{}, fmt.Errorf("qkdbox: CSV key source exhausted (%d keys used, none left) - add more rows or restart the state file", len(s.rows))
	}

	row := s.rows[s.nextIndex]
	s.nextIndex++
	s.persistIndex()

	return Key{KeyID: row.KeyID, KeyB64: row.KeyB64}, nil
}

// GetKeyByID looks a key up anywhere in the file by its ID. Mirrors the
// "slave" side of ETSI 014's dec_keys.
func (s *CSVKeySource) GetKeyByID(keyID string) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row, ok := s.byID[keyID]
	if !ok {
		return Key{}, fmt.Errorf("qkdbox: CSV key source has no key with key_id %q", keyID)
	}
	return Key{KeyID: row.KeyID, KeyB64: row.KeyB64}, nil
}

// RemainingKeys reports how many not-yet-used rows are left, for the
// dashboard/logs.
func (s *CSVKeySource) RemainingKeys() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows) - s.nextIndex
}

type csvPersistedState struct {
	NextIndex int `json:"next_index"`
}

func (s *CSVKeySource) loadPersistedIndex() int {
	if s.statePath == "" {
		return 0
	}
	data, err := os.ReadFile(s.statePath)
	if err != nil {
		return 0 // no state file yet - start from the beginning
	}
	var state csvPersistedState
	if err := json.Unmarshal(data, &state); err != nil {
		return 0
	}
	return state.NextIndex
}

func (s *CSVKeySource) persistIndex() {
	if s.statePath == "" {
		return
	}
	data, err := json.Marshal(csvPersistedState{NextIndex: s.nextIndex})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.statePath), 0o700)
	_ = os.WriteFile(s.statePath, data, 0o600)
}

// Compile-time check that *CSVKeySource satisfies KeySource.
var _ KeySource = (*CSVKeySource)(nil)
