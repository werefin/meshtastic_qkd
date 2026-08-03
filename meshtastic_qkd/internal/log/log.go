// Package log emits structured, human-readable log lines with microsecond
// timestamps, a level, a role and an operation tag.
//
// Line format:
//
//	2026/01/22 18:04:40.628630 [INFO] MASTER[9999] [REQ] request QKD key from ...
//	└─ timestamp ────────────┘ └lvl┘ └─role[id]─┘ └tag┘ └─ message ─────────────
//
// Fixed-width leading fields keep columns aligned across lines, so a long run
// can be scanned by eye and still parsed by field position.
package log

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Levels.
const (
	LevelInfo  = "INFO"
	LevelWarn  = "WARN"
	LevelError = "ERROR"
)

// Tags mark what kind of operation a line describes.
const (
	TagPool    = "POOL" // key pool loading and accounting
	TagKey     = "KEY"  // taking a QKD key
	TagPSK     = "PSK"  // writing a key into a radio's channel
	TagCfg     = "CFG"  // Meshtastic client handshake / config exchange
	TagRequest = "REQ"  // outbound request
	TagSend    = "SND"  // packet transmitted
	TagRecv    = "RCV"  // packet received
	TagCrypto  = "CRY"  // encrypt / decrypt
	TagRotate  = "ROT"  // key rotation cycle
	TagOK      = "OK"   // successful completion
	TagErr     = "ERR"  // failure
)

const timeFormat = "2006/01/02 15:04:05.000000"

// Logger writes log lines for one role.
type Logger struct {
	role string
	id   string

	mu sync.Mutex // serializes writes so concurrent goroutines can't interleave
	w  io.Writer
}

// New returns a Logger for the given role and id, writing to stderr.
// Role is conventionally upper-case (SENDER, RECEIVER, ROTATOR); id is any
// short identifier - a process id, a node serial, a cycle number.
func New(role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, w: os.Stderr}
}

// To returns a Logger writing somewhere other than stderr.
func To(w io.Writer, role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, w: w}
}

// With returns a Logger for a different role/id sharing this one's output, so
// per-node loggers stay serialized against each other.
func (l *Logger) With(role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, w: l.w}
}

func (l *Logger) Info(tag, format string, args ...any)  { l.write(LevelInfo, tag, format, args...) }
func (l *Logger) Warn(tag, format string, args ...any)  { l.write(LevelWarn, tag, format, args...) }
func (l *Logger) Error(tag, format string, args ...any) { l.write(LevelError, tag, format, args...) }

func (l *Logger) write(level, tag, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)

	tagPart := ""
	if tag != "" {
		tagPart = "[" + tag + "] "
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "%s [%s] %s[%s] %s%s\n",
		time.Now().Format(timeFormat), level, l.role, l.id, tagPart, msg)
}
