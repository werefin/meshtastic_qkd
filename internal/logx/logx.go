// Package logx writes the one log line format, [INFO] KMS [KEY] epoch 3: key_ID 9f1c... from the box, with a timestamp in front
// unless the journal, which stamps every line itself, is the output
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
	role  string
	id    string
	stamp bool        // false under the journal, which has its own time on every line
	mu    *sync.Mutex // shared by every Logger derived with With, so lines never interleave
	w     io.Writer
}

// New logs to stderr: under systemd that is the journal, then lines carry no time of their own
func New(role, id string) *Logger {
	l := To(os.Stderr, role, id)
	l.stamp = os.Getenv("JOURNAL_STREAM") == ""
	return l
}

func To(w io.Writer, role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, stamp: true, mu: &sync.Mutex{}, w: w}
}

// With returns a Logger for another role that shares this one's output and lock
func (l *Logger) With(role, id string) *Logger {
	return &Logger{role: strings.ToUpper(role), id: id, stamp: l.stamp, mu: l.mu, w: l.w}
}

func (l *Logger) Info(tag, format string, args ...any)  { l.write("INFO", tag, format, args...) }
func (l *Logger) Warn(tag, format string, args ...any)  { l.write("WARN", tag, format, args...) }
func (l *Logger) Error(tag, format string, args ...any) { l.write("ERROR", tag, format, args...) }

func (l *Logger) write(level, tag, format string, args ...any) {
	var b strings.Builder
	if l.stamp {
		b.WriteString(time.Now().Format(timeFormat) + " ")
	}
	b.WriteString("[" + level + "] " + l.role)
	if l.id != "" {
		b.WriteString("[" + l.id + "]")
	}
	if tag != "" {
		b.WriteString(" [" + tag + "]")
	}
	b.WriteString(" " + fmt.Sprintf(format, args...) + "\n")
	l.mu.Lock()
	defer l.mu.Unlock()
	io.WriteString(l.w, b.String())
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
