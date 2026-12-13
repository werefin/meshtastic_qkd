// Package logx writes the project's one log line format:
//
//	2026/12/13 11:53:53.950123 [INFO] KMS[812] [KEY] enc_keys gave key_ID 9f1c... (256 bits)
package logx

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Tags say what a line is about, so journalctl output can be filtered with grep
const (
	TagKey    = "KEY" // QKD key retrieval from the QKD box
	TagPSK    = "PSK" // a key going into, or read back from, the radio
	TagCfg    = "CFG" // configuration and radio handshake
	TagNet    = "NET" // peer link between the two Pis
	TagTLS    = "TLS" // certificates
	TagClock  = "CLK" // clock offset between the two Pis
	TagAir    = "AIR" // over-the-air probe under the new key
	TagRot    = "ROT" // rotation lifecycle
	TagSend   = "SND" // application message sent
	TagRecv   = "RCV" // application message received
	TagCrypto = "CRY" // application-layer encryption
	TagOK     = "OK"
	TagErr    = "ERR"
)

const timeFormat = "2006/01/02 15:04:05.000000"

type Logger struct {
	role string
	id   string
	mu   *sync.Mutex // shared by every Logger derived with With, so lines never interleave
	w    io.Writer
}

// New logs to stderr: under systemd that is the journal
func New(role, id string) *Logger { return To(os.Stderr, role, id) }

func To(w io.Writer, role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, mu: &sync.Mutex{}, w: w}
}

// With returns a Logger for another role that shares this one's output and lock
func (l *Logger) With(role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, mu: l.mu, w: l.w}
}

func (l *Logger) Info(tag, format string, args ...any)  { l.write("INFO", tag, format, args...) }
func (l *Logger) Warn(tag, format string, args ...any)  { l.write("WARN", tag, format, args...) }
func (l *Logger) Error(tag, format string, args ...any) { l.write("ERROR", tag, format, args...) }

func (l *Logger) write(level, tag, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	tagPart := ""
	if tag != "" {
		tagPart = "[" + tag + "] "
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "%s [%s] %s[%s] %s%s\n", time.Now().Format(timeFormat), level, l.role, l.id, tagPart, msg)
}

// Discard is a Logger that writes nowhere, for tests
func Discard() *Logger { return To(io.Discard, "TEST", "0") }

// Clean makes text that came from the network safe to log: no control characters, so no forged log lines, and bounded length
func Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 200 {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			b.WriteRune('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
