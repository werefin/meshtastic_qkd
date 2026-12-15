package webui

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PasswordFile  = "password"
	SetupCodeFile = "setup-code"
	cookieName    = "__Host-qkdui"
	iterations    = 600_000
	minPassword   = 10
	idleTimeout   = 30 * time.Minute
	maxSession    = 12 * time.Hour
	maxSessions   = 16
)

type session struct{ created, seen time.Time }

// Auth signs the operator in: a one-time setup code the first time, then a password; sessions live in memory only
type Auth struct {
	dir      string
	tryMu    sync.Mutex // one attempt at a time, so the back-off holds
	mu       sync.Mutex
	sessions map[[32]byte]session
	fails    int
	next     time.Time
}

func NewAuth(dir string) *Auth { return &Auth{dir: dir, sessions: map[[32]byte]session{}} }

// HasPassword is false until the first sign-in with the setup code chose one
func (a *Auth) HasPassword() bool {
	_, err := os.Stat(filepath.Join(a.dir, PasswordFile))
	return err == nil
}

// NewSetupCode writes a fresh one-time code, about 80 bits, and forgets the password; uid and gid own the file when set
func NewSetupCode(dir string, uid, gid int) (string, error) {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, 16)
	rand.Read(b)
	var sb strings.Builder
	for i, v := range b {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(v)%len(alphabet)])
	}
	code := sb.String()
	os.Remove(filepath.Join(dir, PasswordFile))
	if err := writeSecret(filepath.Join(dir, SetupCodeFile), []byte(code+"\n"), uid, gid); err != nil {
		return "", err
	}
	return code, nil
}

func (a *Auth) gate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if wait := time.Until(a.next); wait > 0 {
		return fmt.Errorf("too many wrong attempts, try again in %ds", int(wait.Seconds())+1)
	}
	return nil
}

func (a *Auth) failed() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fails++
	a.next = time.Now().Add(min(time.Second<<min(a.fails-1, 6), time.Minute))
	return errors.New("wrong password or code")
}

// First trades the setup code for a password and a session
func (a *Auth) First(w http.ResponseWriter, code, password string) error {
	a.tryMu.Lock()
	defer a.tryMu.Unlock()
	if err := a.gate(); err != nil {
		return err
	}
	if a.HasPassword() {
		return errors.New("a password is already set: sign in with it")
	}
	want, err := os.ReadFile(filepath.Join(a.dir, SetupCodeFile))
	if err != nil {
		return errors.New("no setup code on this Pi: run sudo qkdkms ui once more")
	}
	norm := func(s string) []byte {
		return []byte(strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s))))
	}
	if subtle.ConstantTimeCompare(norm(code), norm(string(want))) != 1 {
		return a.failed()
	}
	if err := a.setPassword(password); err != nil {
		return err
	}
	os.Remove(filepath.Join(a.dir, SetupCodeFile))
	a.succeeded()
	a.start(w)
	return nil
}

// Login checks the password and opens a session
func (a *Auth) Login(w http.ResponseWriter, password string) error {
	a.tryMu.Lock()
	defer a.tryMu.Unlock()
	if err := a.gate(); err != nil {
		return err
	}
	stored, err := os.ReadFile(filepath.Join(a.dir, PasswordFile))
	if err != nil {
		return errors.New("no password yet: sign in with the setup code")
	}
	if !checkPassword(strings.TrimSpace(string(stored)), password) {
		return a.failed()
	}
	a.succeeded()
	a.start(w)
	return nil
}

// Change replaces the password after checking the current one; every other session ends
func (a *Auth) Change(w http.ResponseWriter, r *http.Request, old, password string) error {
	a.tryMu.Lock()
	defer a.tryMu.Unlock()
	if err := a.gate(); err != nil {
		return err
	}
	stored, err := os.ReadFile(filepath.Join(a.dir, PasswordFile))
	if err != nil || !checkPassword(strings.TrimSpace(string(stored)), old) {
		return a.failed()
	}
	if err := a.setPassword(password); err != nil {
		return err
	}
	a.succeeded()
	a.mu.Lock()
	clear(a.sessions)
	a.mu.Unlock()
	a.start(w)
	return nil
}

func (a *Auth) setPassword(p string) error {
	if len([]rune(p)) < minPassword {
		return fmt.Errorf("the password needs at least %d characters", minPassword)
	}
	h, err := hashPassword(p)
	if err != nil {
		return err
	}
	return writeSecret(filepath.Join(a.dir, PasswordFile), []byte(h+"\n"), -1, -1)
}

func (a *Auth) succeeded() {
	a.mu.Lock()
	a.fails, a.next = 0, time.Time{}
	a.mu.Unlock()
}

// start sets a fresh random session cookie: host-only, HTTPS-only, invisible to scripts, never sent cross-site
func (a *Auth) start(w http.ResponseWriter) {
	tok := make([]byte, 32)
	rand.Read(tok)
	now := time.Now()
	a.mu.Lock()
	a.prune(now)
	for len(a.sessions) >= maxSessions {
		var oldest [32]byte
		first := true
		for k, s := range a.sessions {
			if first || s.created.Before(a.sessions[oldest].created) {
				oldest, first = k, false
			}
		}
		delete(a.sessions, oldest)
	}
	a.sessions[sha256.Sum256(tok)] = session{created: now, seen: now}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: base64.RawURLEncoding.EncodeToString(tok), Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(maxSession.Seconds())})
}

// Valid reports whether the request carries a live session, and keeps it alive
func (a *Auth) Valid(r *http.Request) bool {
	k, ok := sessionKey(r)
	if !ok {
		return false
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prune(now)
	s, ok := a.sessions[k]
	if !ok {
		return false
	}
	s.seen = now
	a.sessions[k] = s
	return true
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if k, ok := sessionKey(r); ok {
		a.mu.Lock()
		delete(a.sessions, k)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (a *Auth) prune(now time.Time) {
	for k, s := range a.sessions {
		if now.Sub(s.seen) > idleTimeout || now.Sub(s.created) > maxSession {
			delete(a.sessions, k)
		}
	}
}

func sessionKey(r *http.Request) ([32]byte, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return [32]byte{}, false
	}
	tok, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(tok) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256(tok), true
}

func hashPassword(p string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	dk, err := pbkdf2.Key(sha256.New, p, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iterations, enc(salt), enc(dk)), nil
}

func checkPassword(stored, p string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	if err != nil || iter < 100_000 || iter > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(f[2])
	want, err2 := base64.RawStdEncoding.DecodeString(f[3])
	if err1 != nil || err2 != nil || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, p, salt, iter, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// writeSecret replaces a file in one rename, mode 600, owned by uid:gid when those are not -1
func writeSecret(path string, b []byte, uid, gid int) error {
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && uid >= 0 {
		err = os.Chown(tmp, uid, gid)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
