package api

import (
	"embed"
	"net/http"
	"net/http/httptest"
	"testing"

	"kms-go/internal/keystore"
)

// Zero FS is enough: fs.Sub fails on it, so Handler skips the static file route and leaves the /api endpoints under test
var noDashboard embed.FS

type stubApp struct{ rotated, sent bool }

func (s *stubApp) RotateNow() error                        { s.rotated = true; return nil }
func (s *stubApp) SendTestMessage(link, text string) error { s.sent = true; return nil }

func testServer(t *testing.T, token string) http.Handler {
	t.Helper()
	app := &stubApp{}
	s := New(keystore.New(t.TempDir()+"/keys.json", 10), nil, app, app)
	s.SetToken(token)
	return s.Handler(noDashboard)
}

// Audit log carries decrypted message text, so an unauthenticated read of any endpoint must be refused
func TestEndpointsRequireToken(t *testing.T) {
	h := testServer(t, "s3cret")

	for _, path := range []string{"/api/status", "/api/history", "/api/log", "/api/rotate", "/api/send"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token returned %d, want 401", path, w.Code)
		}
	}
}

func TestWrongTokenRejected(t *testing.T) {
	h := testServer(t, "s3cret")

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	r.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token returned %d, want 401", w.Code)
	}
}

func TestBearerTokenAccepted(t *testing.T) {
	h := testServer(t, "s3cret")

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	r.Header.Set("Authorization", "Bearer s3cret")
	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("correct token returned %d, want 200", w.Code)
	}
}

// Unset token must fail closed rather than serve everything
func TestMissingTokenConfigFailsClosed(t *testing.T) {
	h := testServer(t, "")

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	r.Header.Set("Authorization", "Bearer anything")
	h.ServeHTTP(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured token returned %d, want 503", w.Code)
	}
}
