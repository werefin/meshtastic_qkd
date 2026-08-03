// Package keystore manages the currently-active symmetric key, keeps a
// short rotation history in memory for the dashboard, and persists just
// enough state to disk so a restart doesn't lose track of the active
// key_ID (the raw key material itself is re-fetched from the QKD KMS on
// restart rather than trusted from disk, for safety).
package keystore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type ActiveKey struct {
	KeyID     string    `json:"key_id"`
	Key       []byte    `json:"-"` // never serialized to disk
	CreatedAt time.Time `json:"created_at"`
}

type HistoryEntry struct {
	KeyID     string    `json:"key_id"`
	CreatedAt time.Time `json:"created_at"`
	RotatedAt time.Time `json:"rotated_at,omitempty"`
}

type persistedState struct {
	ActiveKeyID string    `json:"active_key_id"`
	CreatedAt   time.Time `json:"created_at"`
}

type Store struct {
	mu          sync.RWMutex
	active      *ActiveKey
	history     []HistoryEntry
	maxHistory  int
	persistPath string
}

func New(persistPath string, maxHistory int) *Store {
	if maxHistory <= 0 {
		maxHistory = 100
	}
	return &Store{
		maxHistory:  maxHistory,
		persistPath: persistPath,
	}
}

// SetActive installs a new active key, pushing the previous one into history.
func (s *Store) SetActive(keyID string, key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	if s.active != nil {
		s.history = append(s.history, HistoryEntry{
			KeyID:     s.active.KeyID,
			CreatedAt: s.active.CreatedAt,
			RotatedAt: now,
		})
		if len(s.history) > s.maxHistory {
			s.history = s.history[len(s.history)-s.maxHistory:]
		}
	}

	s.active = &ActiveKey{KeyID: keyID, Key: key, CreatedAt: now}
	_ = s.persist() // best-effort; a failed write shouldn't block rotation
}

// Active returns the current active key, or an error if none is set yet.
func (s *Store) Active() (ActiveKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return ActiveKey{}, fmt.Errorf("keystore: no active key set")
	}
	return *s.active, nil
}

// History returns a copy of the rotation history, most recent last.
func (s *Store) History() []HistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]HistoryEntry, len(s.history))
	copy(out, s.history)
	return out
}

// Age returns how long the active key has been in service.
func (s *Store) Age() (time.Duration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return 0, fmt.Errorf("keystore: no active key set")
	}
	return time.Since(s.active.CreatedAt), nil
}

func (s *Store) persist() error {
	if s.persistPath == "" || s.active == nil {
		return nil
	}
	state := persistedState{ActiveKeyID: s.active.KeyID, CreatedAt: s.active.CreatedAt}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.persistPath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.persistPath, data, 0o600)
}
