package pad

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"meshtastic_qkd/internal/logx"
)

const maxPerRequest = 16

// KME serves one SAE from its pad copy: master's enc_keys takes next unused keys, slave's dec_keys takes keys master named;
// both move State forward before a key leaves, then wipe it
type KME struct {
	pad    *File
	state  *State
	local  string
	peer   string
	master bool
	log    *logx.Logger

	mu sync.Mutex
}

// OpenKME opens dir/pad and dir/state for SAE local
func OpenKME(dir, local string, log *logx.Logger) (*KME, error) {
	p, err := Open(filepath.Join(dir, "pad"))
	if err != nil {
		return nil, err
	}
	st, err := LoadState(filepath.Join(dir, "state"))
	if err != nil {
		p.Close()
		return nil, err
	}
	k := &KME{pad: p, state: st, local: local, log: log}
	switch local {
	case p.Master:
		k.master, k.peer = true, p.Slave
	case p.Slave:
		k.peer = p.Master
	default:
		p.Close()
		return nil, fmt.Errorf("pad: made for %s --> %s, not for SAE %s", p.Master, p.Slave, local)
	}
	if log == nil {
		k.log = logx.Discard()
	}
	return k, nil
}

func (k *KME) Close() error { return k.pad.Close() }

func (k *KME) Header() Header { return k.pad.Header }

func (k *KME) next() uint64 { return k.state.Next[k.pad.IDString()] }

// Left is how many keys this side can still hand out or fetch
func (k *KME) Left() uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.pad.Keys - min(k.next(), k.pad.Keys)
}

// TLSConfig is server side of mutual TLS 1.3: server certificate, clients verified against ca
func TLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("pad: no certificate in %s", caFile)
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}, nil
}

func (k *KME) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/keys/{sae}/status", k.auth(k.status))
	mux.HandleFunc("GET /api/v1/keys/{sae}/enc_keys", k.auth(k.encKeys))
	mux.HandleFunc("POST /api/v1/keys/{sae}/enc_keys", k.auth(k.encKeys))
	mux.HandleFunc("GET /api/v1/keys/{sae}/dec_keys", k.auth(k.decKeys))
	mux.HandleFunc("POST /api/v1/keys/{sae}/dec_keys", k.auth(k.decKeys))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		etsiError(w, 400, "unknown path or method "+r.Method+" "+r.URL.Path)
	})
	return mux
}

// auth: caller is SAE named in its client certificate's CN, and this KME serves only its local SAE about its peer
func (k *KME) auth(h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			etsiError(w, 401, "client certificate required")
			return
		}
		if cn := r.TLS.PeerCertificates[0].Subject.CommonName; cn != k.local {
			k.log.Warn(logx.TagTLS, "refused SAE %q, this KME serves %s", logx.Clean(cn), k.local)
			etsiError(w, 401, "SAE "+cn+" is not registered here")
			return
		}
		if r.PathValue("sae") != k.peer {
			etsiError(w, 400, "unknown SAE ID "+r.PathValue("sae")+", this pad pairs "+k.local+" with "+k.peer)
			return
		}
		h(w, r)
	}
}

func (k *KME) status(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"source_KME_ID":       "pad-" + k.local,
		"target_KME_ID":       "pad-" + k.peer,
		"master_SAE_ID":       k.local,
		"slave_SAE_ID":        k.peer,
		"key_size":            KeyBytes * 8,
		"stored_key_count":    k.Left(),
		"max_key_count":       k.pad.Keys,
		"max_key_per_request": maxPerRequest,
		"max_key_size":        KeyBytes * 8,
		"min_key_size":        KeyBytes * 8,
		"max_SAE_ID_count":    0,
	})
}

func (k *KME) encKeys(w http.ResponseWriter, r *http.Request) {
	if !k.master {
		etsiError(w, 400, k.local+" only fetches keys "+k.peer+" named: enc_keys belongs to "+k.peer)
		return
	}
	number, size := 1, KeyBytes*8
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
		if len(body.AdditionalSlaveSAEs) > 0 || len(body.ExtensionMandatory) > 0 {
			etsiError(w, 400, "additional slave SAEs and extensions not supported")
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
	if number < 1 || number > maxPerRequest {
		etsiError(w, 400, fmt.Sprintf("number must be 1..%d", maxPerRequest))
		return
	}
	if size != KeyBytes*8 {
		etsiError(w, 400, fmt.Sprintf("size must be %d", KeyBytes*8))
		return
	}

	k.mu.Lock()
	from := k.next()
	if from+uint64(number) > k.pad.Keys {
		k.mu.Unlock()
		k.log.Error(logx.TagKey, "pad exhausted: %d keys left, %d asked; generate a new pad", k.pad.Keys-min(from, k.pad.Keys), number)
		etsiError(w, 503, "pad exhausted")
		return
	}
	ids, keys, err := k.take(from, from+uint64(number), nil)
	left := k.pad.Keys - min(k.next(), k.pad.Keys)
	k.mu.Unlock()
	if err != nil {
		k.log.Error(logx.TagKey, "enc_keys: %v", err)
		etsiError(w, 503, "pad unreadable")
		return
	}
	k.log.Info(logx.TagKey, "enc_keys %s --> %s, %d keys, key_ID %v, %d keys left", k.local, k.peer, number, ids, left)
	writeKeys(w, ids, keys)
}

func (k *KME) decKeys(w http.ResponseWriter, r *http.Request) {
	if k.master {
		etsiError(w, 400, k.local+" draws keys with enc_keys: dec_keys belongs to "+k.peer)
		return
	}
	var ids []string
	if r.Method == http.MethodPost {
		var body struct {
			KeyIDs []struct {
				KeyID string `json:"key_ID"`
			} `json:"key_IDs"`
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
	if len(ids) == 0 || len(ids) > maxPerRequest {
		etsiError(w, 400, fmt.Sprintf("1..%d key_IDs required", maxPerRequest))
		return
	}

	k.mu.Lock()
	from := k.next()
	idx := make([]uint64, len(ids))
	var bad []map[string]any
	for n, id := range ids {
		i, ok := ParseKeyID(k.pad.ID, id)
		// each key once, in order: anything not beyond last fetched key was used or skipped, and stays refused
		if !ok || i < from || i >= k.pad.Keys || (n > 0 && i <= idx[n-1]) {
			bad = append(bad, map[string]any{"key_ID": id})
		}
		idx[n] = i
	}
	if len(bad) > 0 {
		k.mu.Unlock()
		k.log.Warn(logx.TagKey, "dec_keys from %s for %v refused: not on this pad, already used, or out of order", k.local, ids)
		etsiError(w, 400, "key not found", bad...)
		return
	}
	_, keys, err := k.take(from, idx[len(idx)-1]+1, idx)
	left := k.pad.Keys - min(k.next(), k.pad.Keys)
	k.mu.Unlock()
	if err != nil {
		k.log.Error(logx.TagKey, "dec_keys: %v", err)
		etsiError(w, 400, "key not found")
		return
	}
	k.log.Info(logx.TagKey, "dec_keys %s <-- %s, key_ID %v delivered and wiped, %d keys left", k.local, k.peer, ids, left)
	writeKeys(w, ids, keys)
}

// take moves state first, reads keys at idx (all of from..to-1 when idx is nil), then wipes from..to-1;
// a crash at any point loses keys, never hands one out twice. Caller holds mu
func (k *KME) take(from, to uint64, idx []uint64) ([]string, [][]byte, error) {
	if err := k.state.Advance(k.pad.IDString(), to); err != nil {
		return nil, nil, err
	}
	if idx == nil {
		for i := from; i < to; i++ {
			idx = append(idx, i)
		}
	}
	var ids []string
	var keys [][]byte
	for _, i := range idx {
		b := make([]byte, KeyBytes)
		if err := k.pad.Key(i, b); err != nil {
			for _, x := range keys {
				clear(x)
			}
			clear(b)
			k.pad.Wipe(from, to)
			return nil, nil, err
		}
		ids = append(ids, KeyID(k.pad.ID, i))
		keys = append(keys, b)
	}
	if err := k.pad.Wipe(from, to); err != nil {
		for _, x := range keys {
			clear(x)
		}
		return nil, nil, err
	}
	return ids, keys, nil
}

// writeKeys sends ETSI 014 key container from one buffer sized up front, so no copy of a key is left behind, then zeroes it
func writeKeys(w http.ResponseWriter, ids []string, keys [][]byte) {
	buf := make([]byte, 0, 16+len(ids)*(64+base64.StdEncoding.EncodedLen(KeyBytes)))
	buf = append(buf, `{"keys":[`...)
	for n, id := range ids {
		if n > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"key_ID":"`...)
		buf = append(buf, id...)
		buf = append(buf, `","key":"`...)
		buf = base64.StdEncoding.AppendEncode(buf, keys[n])
		buf = append(buf, `"}`...)
		clear(keys[n])
	}
	buf = append(buf, "]}\n"...)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	w.Write(buf)
	clear(buf)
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
