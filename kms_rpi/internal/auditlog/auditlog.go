// Package auditlog writes an append-only JSON-lines log of key rotations
// and message events. Deliberately file-based (not SQLite) so the project
// has zero external/cgo dependencies and builds cleanly on a Pi with no
// package proxy access.
package auditlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Event struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"` // "key_rotation", "message_sent", "message_received", "error"
	Detail    string    `json:"detail"`
}

type Logger struct {
	mu   sync.Mutex
	path string
}

func New(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return &Logger{path: path}, nil
}

func (l *Logger) Log(eventType, detail string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	line, err := json.Marshal(Event{Timestamp: time.Now(), Type: eventType, Detail: detail})
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// Tail returns the last n events (or fewer if the log is shorter).
// Simple and fine for a demo-scale audit log; not optimized for huge files.
func (l *Logger) Tail(n int) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	data, err := os.ReadFile(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var events []Event
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var e Event
		if err := dec.Decode(&e); err != nil {
			break
		}
		events = append(events, e)
	}

	if n > 0 && len(events) > n {
		events = events[len(events)-n:]
	}
	return events, nil
}
