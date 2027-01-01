// Package mockkms simulates two QKD boxes' KMEs behind ETSI GS QKD 014 v1.1.1: status, enc_keys, dec_keys (GET and POST), mutual TLS,
// each key delivered once to the right SAE; keys accrue at a set rate, and an admin endpoint cuts the link or plays an eavesdropper
package mockkms

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"meshtastic_qkd/internal/logx"
)

type Config struct {
	PKI       PKI
	SAEA      string
	SAEB      string
	KMEA      string
	KMEB      string
	KeySize   int     // bits, the box's default key size
	Rate      float64 // keys per second the simulated QKD link distils
	Max       int     // max_key_count
	Initial   int     // key buffer at start
	MaxPerReq int
	Log       *logx.Logger
}

type reservation struct {
	master, slave string
	key           []byte
	at            time.Time
}

// reserveTTL: a key slave never fetched expires, as on a real KMS, so the mock's memory stays bounded
const reserveTTL = 10 * time.Minute

// expire drops reservations older than reserveTTL, wiping their keys; the caller holds mu
func (p *Pair) expire() {
	for id, r := range p.reserved {
		if time.Since(r.at) > reserveTTL {
			for i := range r.key {
				r.key[i] = 0
			}
			delete(p.reserved, id)
		}
	}
}

// Pair is the two KMEs and the QKD link between them; the shared state is what the boxes keep in sync over their own classical channel
type Pair struct {
	cfg Config

	mu       sync.Mutex
	stock    int // keys distilled and not yet handed out, identical at both ends
	reserved map[string]reservation
	linkUp   bool
	issued   int
	fetched  int

	servers []*http.Server
}

func New(cfg Config) *Pair {
	if cfg.KeySize == 0 {
		cfg.KeySize = 256
	}
	if cfg.Max == 0 {
		cfg.Max = 2000
	}
	if cfg.MaxPerReq == 0 {
		cfg.MaxPerReq = 128
	}
	if cfg.KMEA == "" {
		cfg.KMEA = "KME_A"
	}
	if cfg.KMEB == "" {
		cfg.KMEB = "KME_B"
	}
	if cfg.Log == nil {
		cfg.Log = logx.Discard()
	}
	return &Pair{cfg: cfg, stock: min(cfg.Initial, cfg.Max), reserved: map[string]reservation{}, linkUp: true}
}

// Start serves KME A on lnA and KME B on lnB until ctx ends
func (p *Pair) Start(ctx context.Context, lnA, lnB net.Listener) error {
	pool := x509.NewCertPool()
	ca, err := os.ReadFile(p.cfg.PKI.path("ca.crt"))
	if err != nil {
		return err
	}
	pool.AppendCertsFromPEM(ca)

	for _, k := range []struct {
		ln        net.Listener
		file      string
		kme, peer string
		sae, peSA string
	}{
		{lnA, "kme-a", p.cfg.KMEA, p.cfg.KMEB, p.cfg.SAEA, p.cfg.SAEB},
		{lnB, "kme-b", p.cfg.KMEB, p.cfg.KMEA, p.cfg.SAEB, p.cfg.SAEA},
	} {
		cert, err := tls.LoadX509KeyPair(p.cfg.PKI.path(k.file+".crt"), p.cfg.PKI.path(k.file+".key"))
		if err != nil {
			return err
		}
		e := &kme{pair: p, id: k.kme, peer: k.peer, sae: k.sae, peerSAE: k.peSA}
		srv := &http.Server{
			Handler:           e.routes(),
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				ClientCAs:    pool,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				MinVersion:   tls.VersionTLS13,
			},
			ErrorLog: nil,
		}
		p.servers = append(p.servers, srv)
		go srv.ServeTLS(k.ln, "", "")
	}
	go p.distil(ctx)
	go func() {
		<-ctx.Done()
		for _, s := range p.servers {
			s.Close()
		}
	}()
	return nil
}

// distil grows the key buffer at Rate while the link is up
func (p *Pair) distil(ctx context.Context) {
	if p.cfg.Rate <= 0 {
		return
	}
	t := time.NewTicker(time.Duration(float64(time.Second) / p.cfg.Rate))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.mu.Lock()
			if p.linkUp && p.stock < p.cfg.Max {
				p.stock++
			}
			p.mu.Unlock()
		}
	}
}

// Admin, on its own listener: keep it on localhost

func (p *Pair) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		writeJSON(w, 200, map[string]any{"link_up": p.linkUp, "key_buffer": p.stock, "max": p.cfg.Max, "rate_per_s": p.cfg.Rate,
			"issued": p.issued, "fetched": p.fetched, "pending": len(p.reserved)})
	})
	mux.HandleFunc("POST /link/down", func(w http.ResponseWriter, _ *http.Request) {
		p.SetLink(false, false)
		writeJSON(w, 200, map[string]string{"link": "down, key buffer kept until used"})
	})
	mux.HandleFunc("POST /link/up", func(w http.ResponseWriter, _ *http.Request) {
		p.SetLink(true, false)
		writeJSON(w, 200, map[string]string{"link": "up"})
	})
	mux.HandleFunc("POST /eve", func(w http.ResponseWriter, _ *http.Request) {
		p.SetLink(false, true)
		writeJSON(w, 200, map[string]string{"link": "down: QBER over threshold, key buffer discarded"})
	})
	return mux
}

// SetLink takes the simulated fiber down or up; discard also drops the key buffer and every key not yet fetched, as after an eavesdropping alarm
func (p *Pair) SetLink(up, discard bool) {
	p.mu.Lock()
	p.linkUp = up
	if discard {
		p.stock = 0
		p.reserved = map[string]reservation{}
	}
	p.mu.Unlock()
	state := "UP"
	if !up {
		state = "DOWN"
	}
	if discard {
		state += ", eavesdropper detected: key buffer and pending keys discarded"
	}
	p.cfg.Log.Warn(logx.TagKey, "QKD link %s", state)
}

// One KME

type kme struct {
	pair         *Pair
	id, peer     string
	sae, peerSAE string
}

func (k *kme) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/keys/{sae}/status", k.auth(k.status))
	mux.HandleFunc("GET /api/v1/keys/{sae}/enc_keys", k.auth(k.encKeys))
	mux.HandleFunc("POST /api/v1/keys/{sae}/enc_keys", k.auth(k.encKeys))
	mux.HandleFunc("GET /api/v1/keys/{sae}/dec_keys", k.auth(k.decKeys))
	mux.HandleFunc("POST /api/v1/keys/{sae}/dec_keys", k.auth(k.decKeys))
	mux.HandleFunc("GET /capabilities", k.skipAuth(k.capabilities))
	mux.HandleFunc("GET /key", k.skipAuth(k.skipNewKey))
	mux.HandleFunc("GET /key/{keyId}", k.skipAuth(k.skipGetKey))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		etsiError(w, 400, "unknown path or method "+r.Method+" "+r.URL.Path)
	})
	return mux
}

// auth: the caller is the SAE named in its client certificate's CN, and a KME serves only the SAE attached to it
func (k *kme) auth(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			etsiError(w, 401, "client certificate required")
			return
		}
		caller := r.TLS.PeerCertificates[0].Subject.CommonName
		if caller != k.sae {
			k.pair.cfg.Log.Warn(logx.TagTLS, "%s: refused SAE %q, this KME serves %s", k.id, logx.Clean(caller), k.sae)
			etsiError(w, 401, "SAE "+caller+" is not registered at "+k.id)
			return
		}
		if r.PathValue("sae") != k.peerSAE {
			etsiError(w, 400, "unknown SAE ID "+r.PathValue("sae")+", this KME pairs "+k.sae+" with "+k.peerSAE)
			return
		}
		h(w, r, caller)
	}
}

func (k *kme) status(w http.ResponseWriter, _ *http.Request, caller string) {
	p := k.pair
	p.mu.Lock()
	stock := p.stock
	p.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"source_KME_ID":       k.id,
		"target_KME_ID":       k.peer,
		"master_SAE_ID":       caller,
		"slave_SAE_ID":        k.peerSAE,
		"key_size":            p.cfg.KeySize,
		"stored_key_count":    stock,
		"max_key_count":       p.cfg.Max,
		"max_key_per_request": p.cfg.MaxPerReq,
		"max_key_size":        1024,
		"min_key_size":        64,
		"max_SAE_ID_count":    0,
	})
}

func (k *kme) encKeys(w http.ResponseWriter, r *http.Request, caller string) {
	p := k.pair
	number, size := 1, p.cfg.KeySize
	if r.Method == http.MethodPost {
		var body struct {
			Number              *int              `json:"number"`
			Size                *int              `json:"size"`
			AdditionalSlaveSAEs []string          `json:"additional_slave_SAE_IDs"`
			ExtensionMandatory  []json.RawMessage `json:"extension_mandatory"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			etsiError(w, 400, "malformed request body")
			return
		}
		if body.Number != nil {
			number = *body.Number
		}
		if body.Size != nil {
			size = *body.Size
		}
		if len(body.AdditionalSlaveSAEs) > 0 {
			etsiError(w, 400, "additional_slave_SAE_IDs not supported", map[string]any{"max_SAE_ID_count": 0})
			return
		}
		if len(body.ExtensionMandatory) > 0 {
			etsiError(w, 400, "not all extension_mandatory parameters are supported")
			return
		}
	} else {
		var err error
		if v := r.URL.Query().Get("number"); v != "" {
			if number, err = strconv.Atoi(v); err != nil {
				etsiError(w, 400, "number must be an integer")
				return
			}
		}
		if v := r.URL.Query().Get("size"); v != "" {
			if size, err = strconv.Atoi(v); err != nil {
				etsiError(w, 400, "size must be an integer")
				return
			}
		}
	}
	if number < 1 || number > p.cfg.MaxPerReq {
		etsiError(w, 400, fmt.Sprintf("number must be 1..%d", p.cfg.MaxPerReq))
		return
	}
	if size < 64 || size > 1024 || size%8 != 0 {
		etsiError(w, 400, "size must be a multiple of 8 between 64 and 1024")
		return
	}

	// a key of size bits uses ceil(size/key_size) distilled keys
	per := (size + p.cfg.KeySize - 1) / p.cfg.KeySize
	p.mu.Lock()
	if p.stock < number*per {
		up := p.linkUp
		p.mu.Unlock()
		msg := "keys exhausted, wait for QKD link to distil more"
		if !up {
			msg = "QKD link down, key buffer empty"
		}
		k.pair.cfg.Log.Warn(logx.TagKey, "%s: enc_keys from %s refused: %s", k.id, caller, msg)
		etsiError(w, 503, msg)
		return
	}
	p.expire()
	p.stock -= number * per
	var keys []map[string]string
	var ids []string
	for i := 0; i < number; i++ {
		key := make([]byte, size/8)
		rand.Read(key)
		id := uuid()
		p.reserved[id] = reservation{master: caller, slave: k.peerSAE, key: key, at: time.Now()}
		keys = append(keys, map[string]string{"key_ID": id, "key": base64.StdEncoding.EncodeToString(key)})
		ids = append(ids, id)
	}
	p.issued += number
	stock := p.stock
	p.mu.Unlock()
	k.pair.cfg.Log.Info(logx.TagKey, "%s: enc_keys %s --> %s, %d x %d bits, key_ID %v, key buffer %d", k.id, caller, k.peerSAE, number, size, ids, stock)
	writeJSON(w, 200, map[string]any{"keys": keys})
}

func (k *kme) decKeys(w http.ResponseWriter, r *http.Request, caller string) {
	p := k.pair
	master := r.PathValue("sae")
	var ids []string
	if r.Method == http.MethodPost {
		var body struct {
			KeyIDs []struct {
				KeyID string `json:"key_ID"`
			} `json:"key_IDs"`
			ExtensionMandatory []json.RawMessage `json:"key_IDs_extension"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
			etsiError(w, 400, "malformed request body")
			return
		}
		for _, x := range body.KeyIDs {
			ids = append(ids, x.KeyID)
		}
	} else if id := r.URL.Query().Get("key_ID"); id != "" {
		ids = []string{id}
	}
	if len(ids) == 0 || len(ids) > p.cfg.MaxPerReq {
		etsiError(w, 400, "key_ID required")
		return
	}

	p.mu.Lock()
	p.expire()
	var missing []map[string]any
	for _, id := range ids {
		res, ok := p.reserved[id]
		if !ok || res.master != master || res.slave != caller {
			missing = append(missing, map[string]any{"key_ID": id})
		}
	}
	if len(missing) > 0 {
		p.mu.Unlock()
		k.pair.cfg.Log.Warn(logx.TagKey, "%s: dec_keys from %s for %v refused: unknown, already delivered, or issued to another SAE", k.id, caller, ids)
		etsiError(w, 400, "key not found", missing...)
		return
	}
	var keys []map[string]string
	for _, id := range ids {
		res := p.reserved[id]
		delete(p.reserved, id) // delivered once, then gone at both ends
		keys = append(keys, map[string]string{"key_ID": id, "key": base64.StdEncoding.EncodeToString(res.key)})
	}
	p.fetched += len(ids)
	p.mu.Unlock()
	k.pair.cfg.Log.Info(logx.TagKey, "%s: dec_keys %s <-- %s, key_ID %v delivered and deleted", k.id, caller, master, ids)
	writeJSON(w, 200, map[string]any{"keys": keys})
}

// SKIP (draft-singh-skip), over the same mutual TLS: the caller is its certificate's CN, keys and keyIds are hex

func (k *kme) skipAuth(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != k.sae {
			etsiError(w, 401, "not a system registered at "+k.id)
			return
		}
		h(w, r, k.sae)
	}
}

func (k *kme) capabilities(w http.ResponseWriter, _ *http.Request, caller string) {
	writeJSON(w, 200, map[string]any{"entropy": false, "key": true, "algorithm": "mock QKD", "localSystemID": caller, "remoteSystemID": []string{k.peerSAE}})
}

func (k *kme) skipNewKey(w http.ResponseWriter, r *http.Request, caller string) {
	p := k.pair
	if r.URL.Query().Get("remoteSystemID") != k.peerSAE {
		etsiError(w, 400, "unknown remoteSystemID")
		return
	}
	size := 256
	if v := r.URL.Query().Get("size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 64 || n > 1024 || n%8 != 0 {
			etsiError(w, 400, "size must be a multiple of 8 between 64 and 1024")
			return
		}
		size = n
	}
	per := (size + p.cfg.KeySize - 1) / p.cfg.KeySize
	p.mu.Lock()
	p.expire()
	if p.stock < per {
		p.mu.Unlock()
		etsiError(w, 503, "keys exhausted")
		return
	}
	p.stock -= per
	key := make([]byte, size/8)
	rand.Read(key)
	var raw [16]byte
	rand.Read(raw[:])
	id := hex.EncodeToString(raw[:])
	p.reserved[id] = reservation{master: caller, slave: k.peerSAE, key: key, at: time.Now()}
	p.issued++
	p.mu.Unlock()
	k.pair.cfg.Log.Info(logx.TagKey, "%s: SKIP key %s --> %s, %d bits, keyId %s", k.id, caller, k.peerSAE, size, id)
	writeJSON(w, 200, map[string]string{"keyId": id, "key": hex.EncodeToString(key)})
}

func (k *kme) skipGetKey(w http.ResponseWriter, r *http.Request, caller string) {
	p := k.pair
	id, master := r.PathValue("keyId"), r.URL.Query().Get("remoteSystemID")
	p.mu.Lock()
	p.expire()
	res, ok := p.reserved[id]
	if !ok || res.master != master || res.slave != caller {
		p.mu.Unlock()
		etsiError(w, 400, "key not found")
		return
	}
	delete(p.reserved, id)
	p.fetched++
	p.mu.Unlock()
	k.pair.cfg.Log.Info(logx.TagKey, "%s: SKIP key %s <-- %s, keyId %s delivered and deleted", k.id, caller, master, id)
	writeJSON(w, 200, map[string]string{"keyId": id, "key": hex.EncodeToString(res.key)})
}

func etsiError(w http.ResponseWriter, code int, msg string, details ...map[string]any) {
	body := map[string]any{"message": msg}
	if len(details) > 0 {
		body["details"] = details
	}
	writeJSON(w, code, body)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
