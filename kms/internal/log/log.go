// Package log writes lines as: 2026/01/22 18:04:40.628630 [INFO] SENDER[9999] [SND] message
package log

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	LevelInfo  = "INFO"
	LevelWarn  = "WARN"
	LevelError = "ERROR"
)

// Tags mark what kind of operation a line describes
const (
	TagPool    = "POOL" // key pool loading and accounting
	TagKey     = "KEY"  // taking a QKD key
	TagPSK     = "PSK"  // writing a key into a radio's channel
	TagCfg     = "CFG"  // handshake and config exchange
	TagRequest = "REQ"  // outbound request to the QKD endpoint
	TagSend    = "SND"
	TagRecv    = "RCV"
	TagCrypto  = "CRY" // encrypt / decrypt
	TagRotate  = "ROT" // key rotation cycle
	TagOK      = "OK"
	TagErr     = "ERR"
)

const timeFormat = "2006/01/02 15:04:05.000000"

type Logger struct {
	role string
	id   string

	mu sync.Mutex // keeps concurrent goroutines from interleaving lines
	w  io.Writer
}

// New returns a Logger writing to stderr --> Role is conventionally upper-case, id is any short identifier: a pid, a node serial, a cycle number
func New(role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, w: os.Stderr}
}

func To(w io.Writer, role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, w: w}
}

// With returns a Logger for another role sharing this one's output, so their writes stay serialized against each other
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
