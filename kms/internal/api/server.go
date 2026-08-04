// Package api exposes status, rotation history, the audit log and manual rotate/send actions over HTTP for the dashboard
package api

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"kms-go/internal/auditlog"
	"kms-go/internal/keystore"
)

// Rotator is implemented by main's rotation logic so the HTTP layer doesn't need to know about the ETSI 014 client or the mesh bridge directly
type Rotator interface {
	RotateNow() error
}

// Messenger sends a plaintext test message through the encrypt+mesh pipeline over the named link ("alice" or "bob", i.e. which Wio Tracker it goes out on)
type Messenger interface {
	SendTestMessage(link string, text string) error
}

type Server struct {
	store     *keystore.Store
	audit     *auditlog.Logger
	rotator   Rotator
	messenger Messenger

	mu             sync.RWMutex
	token          string
	lastReceived   string
	lastReceivedAt time.Time
}

func New(store *keystore.Store, audit *auditlog.Logger, rotator Rotator, messenger Messenger) *Server {
	return &Server{store: store, audit: audit, rotator: rotator, messenger: messenger}
}

// NoteReceived records the most recent decrypted message for the dashboard called by main's receive-loop handler
func (s *Server) NoteReceived(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastReceived = text
	s.lastReceivedAt = time.Now()
}

// SetToken gates every endpoint behind a bearer token --> audit log carries decrypted message text and /api/rotate changes key state
func (s *Server) SetToken(token string) { s.token = token }

func (s *Server) Handler(dashboardFS embed.FS) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/history", s.handleHistory)
	mux.HandleFunc("/api/log", s.handleLog)
	mux.HandleFunc("/api/rotate", s.handleRotate)
	mux.HandleFunc("/api/send", s.handleSend)

	sub, err := fs.Sub(dashboardFS, "web/dashboard")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}

	return s.authenticate(mux)
}

// authenticate accepts the token from the Authorization header or, so the browser can load the dashboard, from a cookie the /?token= link sets
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token == "" {
			http.Error(w, "api_token is not configured, refusing to serve", http.StatusServiceUnavailable)
			return
		}

		if q := r.URL.Query().Get("token"); q != "" && tokenEqual(q, s.token) {
			http.SetCookie(w, &http.Cookie{
				Name: "qkd_token", Value: q, Path: "/",
				HttpOnly: true, SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}

		if !tokenEqual(presentedToken(r), s.token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func presentedToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("qkd_token"); err == nil {
		return c.Value
	}
	return ""
}

// tokenEqual compares in constant time so a wrong token leaks no position
func tokenEqual(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

type statusResponse struct {
	ActiveKeyID     string  `json:"active_key_id,omitempty"`
	KeyAgeSeconds   float64 `json:"key_age_seconds,omitempty"`
	LastReceived    string  `json:"last_received,omitempty"`
	LastReceivedAgo float64 `json:"last_received_seconds_ago,omitempty"`
	HasActiveKey    bool    `json:"has_active_key"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	resp := statusResponse{}

	if active, err := s.store.Active(); err == nil {
		resp.HasActiveKey = true
		resp.ActiveKeyID = active.KeyID
		resp.KeyAgeSeconds = time.Since(active.CreatedAt).Seconds()
	}

	s.mu.RLock()
	if !s.lastReceivedAt.IsZero() {
		resp.LastReceived = s.lastReceived
		resp.LastReceivedAgo = time.Since(s.lastReceivedAt).Seconds()
	}
	s.mu.RUnlock()

	writeJSON(w, resp)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.store.History())
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	events, err := s.audit.Tail(200)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, events)
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if err := s.rotator.RotateNow(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"status": "rotated"})
}

func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Link string `json:"link"`
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Link != "alice" && req.Link != "bob" {
		http.Error(w, `"link" must be "alice" or "bob"`, http.StatusBadRequest)
		return
	}
	if err := s.messenger.SendTestMessage(req.Link, req.Text); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"status": "sent"})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
