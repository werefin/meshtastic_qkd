package webui

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
)

//go:embed static
var staticFS embed.FS

const maxBody = 8 << 20 // certificate uploads included

// nothing loads from another origin, nothing runs inline, the page cannot be framed
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"form-action 'none'; frame-ancestors 'none'; base-uri 'none'"

var pages = map[string]bool{"/": true, "/app.js": true, "/style.css": true, "/logo.svg": true, "/eu-cofunded.png": true}

// Server serves the page and the API; every API call is a POST with a JSON body and a custom header, so no other site can make one
type Server struct {
	admin Admin
	auth  *Auth
	hosts map[string]bool
	files http.Handler
}

func New(admin Admin, stateDir string, extraHosts []string) *Server {
	sub, _ := fs.Sub(staticFS, "static")
	hosts := map[string]bool{}
	for _, h := range append(HostNames(), extraHosts...) {
		hosts[strings.ToLower(h)] = true
	}
	return &Server{admin: admin, auth: NewAuth(stateDir), hosts: hosts, files: http.FileServerFS(sub)}
}

// HostOK accepts an IP address or one of this Pi's own names, which stops DNS rebinding from another site
func (s *Server) HostOK(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	return net.ParseIP(host) != nil || s.hosts[host]
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), serial=()")
	h.Set("Cache-Control", "no-store")
	if !s.HostOK(r.Host) {
		http.Error(w, "unknown host name: use the Pi's address", http.StatusMisdirectedRequest)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.api(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !pages[r.URL.Path] {
		http.NotFound(w, r)
		return
	}
	s.files.ServeHTTP(w, r)
}

type apiError struct {
	Error string `json:"error"`
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		reply(w, http.StatusMethodNotAllowed, apiError{"POST only"})
		return
	}
	if r.Header.Get("X-QKD-UI") != "1" {
		reply(w, http.StatusForbidden, apiError{"missing X-QKD-UI header"})
		return
	}
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, r.Host) {
			reply(w, http.StatusForbidden, apiError{"cross-origin request refused"})
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	defer wipe(body)
	if err != nil {
		reply(w, http.StatusRequestEntityTooLarge, apiError{"request too large"})
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/")
	switch name {
	case "session":
		reply(w, http.StatusOK, map[string]bool{"signed_in": s.auth.Valid(r), "first": !s.auth.HasPassword()})
		return
	case "login", "first", "password":
		var in struct {
			Code     string `json:"code"`
			Password string `json:"password"`
			Old      string `json:"old"`
		}
		if json.Unmarshal(body, &in) != nil {
			reply(w, http.StatusBadRequest, apiError{"bad request"})
			return
		}
		switch name {
		case "login":
			err = s.auth.Login(w, in.Password)
		case "first":
			err = s.auth.First(w, in.Code, in.Password)
		default:
			if !s.auth.Valid(r) {
				reply(w, http.StatusUnauthorized, apiError{"sign in first"})
				return
			}
			err = s.auth.Change(w, r, in.Old, in.Password)
		}
		if err != nil {
			reply(w, http.StatusUnauthorized, apiError{err.Error()})
			return
		}
		reply(w, http.StatusOK, map[string]bool{"ok": true})
		return
	case "logout":
		s.auth.Logout(w, r)
		reply(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if !s.auth.Valid(r) {
		reply(w, http.StatusUnauthorized, apiError{"sign in first"})
		return
	}
	if !Ops[name] {
		reply(w, http.StatusNotFound, apiError{"unknown request"})
		return
	}
	s.forward(w, r, name, body)
}

// forward hands the request to the root helper and streams its events back as JSON lines, as they come
func (s *Server) forward(w http.ResponseWriter, r *http.Request, op string, body []byte) {
	var req Request
	if len(bytes.TrimSpace(body)) > 0 { // no string copy: the body may hold a password or a private key
		if err := json.Unmarshal(body, &req); err != nil {
			reply(w, http.StatusBadRequest, apiError{"bad request"})
			return
		}
	}
	defer req.Wipe()
	req.Op = op
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	err := s.admin.Do(r.Context(), &req, func(ev Event) error {
		if err := enc.Encode(ev); err != nil {
			return err
		}
		return rc.Flush()
	})
	if err != nil {
		enc.Encode(Event{Done: true, Err: "the root helper did not answer: " + err.Error()})
	}
}
