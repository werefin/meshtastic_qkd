package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeAdmin records what reaches the root helper and answers with one data event
type fakeAdmin struct {
	mu   sync.Mutex
	reqs []*Request
}

func (f *fakeAdmin) Do(ctx context.Context, r *Request, fn func(Event) error) error {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.mu.Unlock()
	fn(Event{Data: json.RawMessage(`{"op":"` + r.Op + `"}`)})
	return fn(Event{Done: true, OK: true})
}

func (f *fakeAdmin) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func newTestServer(t *testing.T) (*Server, *fakeAdmin, string) {
	t.Helper()
	dir := t.TempDir()
	code, err := NewSetupCode(dir, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	fa := &fakeAdmin{}
	return New(fa, dir, nil), fa, code
}

func post(t *testing.T, h http.Handler, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "https://192.168.1.20"+path, strings.NewReader(body))
	r.Header.Set("X-QKD-UI", "1")
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func signIn(t *testing.T, s *Server, code string) *http.Cookie {
	t.Helper()
	w := post(t, s, "/api/first", `{"code":"`+code+`","password":"correct horse battery"}`, nil)
	if w.Code != 200 {
		t.Fatalf("first sign-in: %d %s", w.Code, w.Body)
	}
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		t.Fatal("no session cookie")
	}
	return cs[0]
}

func TestPageHeaders(t *testing.T) {
	s, _, _ := newTestServer(t)
	for _, p := range []string{"/", "/app.js", "/style.css", "/logo.svg", "/eu-cofunded.png"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "https://192.168.1.20"+p, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
		h := w.Header()
		if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: security headers missing: %v", p, h)
		}
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "https://192.168.1.20/static/index.html", nil))
	if w.Code != 404 {
		t.Fatalf("a path off the list is served: %d", w.Code)
	}
}

func TestOtherHostNamesRefused(t *testing.T) {
	s, _, _ := newTestServer(t)
	for host, want := range map[string]int{"evil.example": 421, "192.168.1.20": 200, "localhost:8443": 200, "[::1]:443": 200} {
		r := httptest.NewRequest("GET", "https://x/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("Host %s: %d, want %d", host, w.Code, want)
		}
	}
}

// Another site can make a browser send a form or a simple request, never one with a custom header; a GET is refused too
func TestCrossSiteRequestsRefused(t *testing.T) {
	s, fa, code := newTestServer(t)
	c := signIn(t, s, code)
	cases := []func(r *http.Request){
		func(r *http.Request) { r.Header.Del("X-QKD-UI") },
		func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		func(r *http.Request) { r.Header.Set("Origin", "http://192.168.1.20") },
		func(r *http.Request) { r.Method = "GET" },
	}
	for i, mutate := range cases {
		r := httptest.NewRequest("POST", "https://192.168.1.20/api/status", strings.NewReader("{}"))
		r.Header.Set("X-QKD-UI", "1")
		r.AddCookie(c)
		mutate(r)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code < 400 {
			t.Fatalf("case %d went through: %d", i, w.Code)
		}
	}
	if fa.count() != 0 {
		t.Fatal("a refused request reached the root helper")
	}
}

func TestSignInRequired(t *testing.T) {
	s, fa, _ := newTestServer(t)
	for _, op := range []string{"status", "setup", "send", "logs", "certs-import"} {
		if w := post(t, s, "/api/"+op, "{}", nil); w.Code != 401 {
			t.Fatalf("%s without a session: %d", op, w.Code)
		}
	}
	bogus := &http.Cookie{Name: cookieName, Value: strings.Repeat("A", 43)}
	if w := post(t, s, "/api/status", "{}", bogus); w.Code != 401 {
		t.Fatalf("made-up session: %d", w.Code)
	}
	if fa.count() != 0 {
		t.Fatal("an unauthenticated request reached the root helper")
	}
}

func TestFirstSignInAndSession(t *testing.T) {
	s, fa, code := newTestServer(t)
	var sess map[string]bool
	json.Unmarshal(post(t, s, "/api/session", "{}", nil).Body.Bytes(), &sess)
	if !sess["first"] || sess["signed_in"] {
		t.Fatalf("session before sign-in: %v", sess)
	}
	if w := post(t, s, "/api/first", `{"code":"AAAA-BBBB-CCCC-DDDD","password":"correct horse battery"}`, nil); w.Code != 401 {
		t.Fatalf("wrong code: %d", w.Code)
	}
	s.auth.succeeded() // clear the back-off the wrong code started
	if w := post(t, s, "/api/first", `{"code":"`+code+`","password":"short"}`, nil); w.Code != 401 {
		t.Fatalf("short password: %d", w.Code)
	}
	c := signIn(t, s, code)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || !strings.HasPrefix(c.Name, "__Host-") || c.Path != "/" {
		t.Fatalf("session cookie attributes: %+v", c)
	}
	if _, err := os.Stat(filepath.Join(s.auth.dir, SetupCodeFile)); err == nil {
		t.Fatal("setup code still on disk after use")
	}
	if w := post(t, s, "/api/first", `{"code":"`+code+`","password":"another password"}`, nil); w.Code != 401 {
		t.Fatal("setup code worked twice")
	}
	w := post(t, s, "/api/status", "{}", c)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"done":true`) || fa.count() != 1 {
		t.Fatalf("status with a session: %d %s", w.Code, w.Body)
	}
	post(t, s, "/api/logout", "{}", c)
	if w := post(t, s, "/api/status", "{}", c); w.Code != 401 {
		t.Fatal("session still valid after sign-out")
	}
}

func TestWrongPasswordBacksOff(t *testing.T) {
	s, _, code := newTestServer(t)
	signIn(t, s, code)
	if w := post(t, s, "/api/login", `{"password":"wrong password 1"}`, nil); w.Code != 401 {
		t.Fatal("wrong password accepted")
	}
	w := post(t, s, "/api/login", `{"password":"correct horse battery"}`, nil)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "try again") {
		t.Fatalf("no back-off after a wrong password: %d %s", w.Code, w.Body)
	}
}

func TestUnknownOpsNeverReachTheHelper(t *testing.T) {
	s, fa, code := newTestServer(t)
	c := signIn(t, s, code)
	for _, op := range []string{"shell", "../status", "status/../setup", "admin"} {
		if w := post(t, s, "/api/"+op, "{}", c); w.Code != 404 {
			t.Fatalf("%s: %d", op, w.Code)
		}
	}
	if fa.count() != 0 {
		t.Fatal("an unknown op reached the root helper")
	}
}

// Passwords and private keys are zeroed in the web process once the helper has them
func TestSecretsWipedAfterForwarding(t *testing.T) {
	s, fa, code := newTestServer(t)
	c := signIn(t, s, code)
	body := `{"secret":"` + "c2VjcmV0LXBhc3N3b3Jk" + `","files":[{"name":"a.key","data":"UFJJVkFURSBLRVk="}],` +
		`"setup":{"role":"master","pairing":"set","pairing_secret":"MDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmY="}}`
	if w := post(t, s, "/api/setup", body, c); w.Code != 200 {
		t.Fatalf("setup: %d", w.Code)
	}
	r := fa.reqs[0]
	for name, b := range map[string][]byte{"password": r.Secret, "key file": r.Files[0].Data, "pairing secret": r.Setup.PairingSecret} {
		if len(b) == 0 || !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("%s not wiped: %q", name, b)
		}
	}
	if r.Op != "setup" {
		t.Fatalf("op taken from the body instead of the path: %q", r.Op)
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !checkPassword(h, "correct horse battery") || checkPassword(h, "correct horse batterY") {
		t.Fatal("password check wrong")
	}
	for _, bad := range []string{"", "plain", "pbkdf2-sha256$10$c2FsdA$aGFzaA", "md5$1$x$y"} {
		if checkPassword(bad, "") {
			t.Fatalf("malformed hash %q accepted", bad)
		}
	}
}
