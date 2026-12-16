// Package etsi014 fetches fresh keys from a QKD box's KMS over ETSI GS QKD 014, mutual TLS 1.3 only: master calls enc_keys,
// slave calls dec_keys with master's key_ID; the URL path always names the other side's SAE
package etsi014

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"meshtastic_qkd/internal/logx"
)

type Config struct {
	URL            string // https://<box>:<port>/api/v1/keys
	RemoteSAE      string // SAE ID of the other side
	CertFile       string
	KeyFile        string
	CAFile         string // CA that signed the box's server certificate
	ServerName     string // overrides the name checked in the server certificate
	VerifyHostname bool   // false: chain to CAFile still required, only the name check is skipped (boxes with IP-less, CN-only certificates)
	KeyBits        int    // 256 for AES-256
	RequirePQ      bool   // refuse a session without the post-quantum hybrid key exchange
	Timeout        time.Duration
}

// TLSInfo is what the last session with the box negotiated
type TLSInfo struct {
	Version     string
	KeyExchange string
	Cipher      string
	PostQuantum bool
	Resumed     bool
}

func (t TLSInfo) String() string {
	if t.Version == "" {
		return "no session yet"
	}
	s := t.Version + ", " + t.KeyExchange
	if t.PostQuantum {
		s += " (post-quantum hybrid)"
	} else {
		s += " (classical only)"
	}
	s += ", " + t.Cipher
	if t.Resumed {
		s += ", resumed"
	}
	return s
}

type Key struct {
	ID    string
	Bytes []byte
}

// Status is the ETSI 014 status response, stored_key_count is the box's key buffer
type Status struct {
	SourceKME        string `json:"source_KME_ID"`
	TargetKME        string `json:"target_KME_ID"`
	MasterSAE        string `json:"master_SAE_ID"`
	SlaveSAE         string `json:"slave_SAE_ID"`
	KeySize          int    `json:"key_size"`
	StoredKeyCount   int    `json:"stored_key_count"`
	MaxKeyCount      int    `json:"max_key_count"`
	MaxKeyPerRequest int    `json:"max_key_per_request"`
}

type Client struct {
	cfg  Config
	base string
	hc   *http.Client

	mu          sync.Mutex
	defaultBits int
	maxPer      int  // the box's max_key_per_request, 0 until known; learnt as 1 if it refuses several keys in one call
	noPOST      bool // the box refused POST dec_keys once, use GET from then on
	tlsInfo     TLSInfo
}

// TLS reports the last negotiated session with the box
func (c *Client) TLS() TLSInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tlsInfo
}

// CloseIdleConnections drops kept-alive connections, the next request starts a new (resumed) session
func (c *Client) CloseIdleConnections() { c.hc.CloseIdleConnections() }

// TLSConfig builds the client side of the mutual TLS session with the box: client certificate from disk, server verified against CAFile, never
// skipped
func TLSConfig(cfg Config) (*tls.Config, error) {
	if err := CheckKeyFile(cfg.KeyFile); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("etsi014: client certificate %s / key %s: %w", cfg.CertFile, cfg.KeyFile, err)
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("etsi014: CA file (run qkdkms certs trust-kms): %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("etsi014: no certificate in %s", cfg.CAFile)
	}

	tc := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   cfg.ServerName,
		// TLS 1.3 only: forward secrecy and AEAD always, an encrypted handshake, nothing to downgrade to; a box limited to TLS 1.2 is refused
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		// QKD keys travel inside this session: prefer the post-quantum hybrid key exchange, so a recording of the keys port cannot be
		// decrypted later by a quantum computer; classical X25519 and P-256 only if the box offers nothing better
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		// Resume sessions between rotations: TLS 1.3 resumption in Go is always psk_dhe_ke, a fresh key exchange, so forward secrecy holds
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}
	if cfg.RequirePQ {
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if !cfg.VerifyHostname {
		// Same chain verification Go does, minus the host name: InsecureSkipVerify only hands verification over to VerifyConnection
		tc.InsecureSkipVerify = true
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("etsi014: KMS presented no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				return fmt.Errorf("etsi014: KMS certificate does not chain to %s: %w", cfg.CAFile, err)
			}
			return nil
		}
	}
	return tc, nil
}

// CheckKeyFile refuses a private key other users could read
func CheckKeyFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("etsi014: client key: %w", err)
	}
	if st.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("etsi014: %s is readable by every user (mode %o), fix with chmod 640", path, st.Mode().Perm())
	}
	return nil
}

func New(cfg Config) (*Client, error) {
	if !strings.HasPrefix(cfg.URL, "https://") {
		return nil, errors.New("etsi014: KMS URL must be https")
	}
	if cfg.KeyBits == 0 {
		cfg.KeyBits = 256
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	hc, err := HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, base: strings.TrimSuffix(cfg.URL, "/") + "/" + url.PathEscape(cfg.RemoteSAE), hc: hc}, nil
}

// HTTPClient is the HTTPS client every key protocol uses towards the box: TLSConfig's rules, no proxy, no redirects
func HTTPClient(cfg Config) (*http.Client, error) {
	tc, err := TLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	return &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			TLSClientConfig:     tc,
			Proxy:               nil, // never through a proxy taken from the environment
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		// A redirect would carry the client certificate somewhere else
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	err := c.get(ctx, c.base+"/status", &st)
	if err == nil {
		c.mu.Lock()
		if st.KeySize > 0 {
			c.defaultBits = st.KeySize
		}
		if st.MaxKeyPerRequest > 0 && (c.maxPer == 0 || st.MaxKeyPerRequest < c.maxPer) {
			c.maxPer = st.MaxKeyPerRequest
		}
		c.mu.Unlock()
	}
	return st, err
}

// EncKey asks for one new key as master
func (c *Client) EncKey(ctx context.Context) (Key, error) {
	keys, err := c.EncKeys(ctx, 1)
	if err != nil {
		return Key{}, err
	}
	return keys[0], nil
}

// EncKeys asks for n new keys as master, in as few requests as the box's max_key_per_request allows; a box that refuses several in
// one call is asked one at a time from then on --> size is sent only if the box's default differs, some KMS builds reject it
func (c *Client) EncKeys(ctx context.Context, n int) ([]Key, error) {
	c.mu.Lock()
	def, per := c.defaultBits, c.maxPer
	c.mu.Unlock()
	if def == 0 || per == 0 {
		if st, err := c.Status(ctx); err == nil {
			def, per = st.KeySize, st.MaxKeyPerRequest
		}
	}
	if per <= 0 || per > n {
		per = n
	}
	var out []Key
	for len(out) < n {
		m := min(per, n-len(out))
		u := fmt.Sprintf("%s/enc_keys?number=%d", c.base, m)
		if def != c.cfg.KeyBits {
			u += fmt.Sprintf("&size=%d", c.cfg.KeyBits)
		}
		keys, status, err := c.fetchStatus(ctx, u, m)
		if err != nil && status == http.StatusBadRequest && m > 1 {
			c.mu.Lock()
			c.maxPer, per = 1, 1 // several keys in one call refused: one at a time from now on
			c.mu.Unlock()
			continue
		}
		if err != nil {
			for _, k := range out {
				wipe(k.Bytes)
			}
			return nil, err
		}
		out = append(out, keys...)
	}
	return out, nil
}

// DecKeys fetches several keys in one POST dec_keys, as the standard allows; a box that refuses POST gets one GET per key from then on
func (c *Client) DecKeys(ctx context.Context, ids []string) ([]Key, error) {
	if len(ids) == 0 {
		return nil, errors.New("etsi014: no key_ID")
	}
	for _, id := range ids {
		if !ValidKeyID(id) {
			return nil, errors.New("etsi014: malformed key_ID")
		}
	}
	c.mu.Lock()
	noPOST := c.noPOST
	c.mu.Unlock()
	if len(ids) > 1 && !noPOST {
		type kid struct {
			KeyID string `json:"key_ID"`
		}
		body := struct {
			KeyIDs []kid `json:"key_IDs"`
		}{}
		for _, id := range ids {
			body.KeyIDs = append(body.KeyIDs, kid{id})
		}
		b, _ := json.Marshal(body)
		keys, status, err := c.fetchPOST(ctx, c.base+"/dec_keys", b, ids)
		if err == nil {
			return keys, nil
		}
		// a box that refuses POST, or several key_IDs in one call, gets one GET per key from then on
		if status != http.StatusMethodNotAllowed && status != http.StatusNotFound && status != http.StatusNotImplemented && status != http.StatusBadRequest {
			return nil, err
		}
		c.mu.Lock()
		c.noPOST = true
		c.mu.Unlock()
	}
	out := make([]Key, 0, len(ids))
	for _, id := range ids {
		k, err := c.DecKey(ctx, id)
		if err != nil {
			for _, o := range out {
				wipe(o.Bytes)
			}
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// DecKey fetches the key master was given, by key_ID, as slave
func (c *Client) DecKey(ctx context.Context, keyID string) (Key, error) {
	if !ValidKeyID(keyID) {
		return Key{}, errors.New("etsi014: malformed key_ID")
	}
	keys, err := c.fetch(ctx, c.base+"/dec_keys?key_ID="+url.QueryEscape(keyID), 1, []string{keyID})
	if err != nil {
		return Key{}, err
	}
	return keys[0], nil
}

type keysResponse struct {
	Keys []struct {
		ID  string `json:"key_ID"`
		Key string `json:"key"`
	} `json:"keys"`
}

func (c *Client) fetch(ctx context.Context, u string, n int, want []string) ([]Key, error) {
	var resp keysResponse
	if _, err := c.do(ctx, http.MethodGet, u, nil, &resp); err != nil {
		return nil, err
	}
	return c.keysFrom(resp, n, want)
}

// fetchStatus is fetch for enc_keys, also returning the HTTP status so a refused number of keys can be told apart
func (c *Client) fetchStatus(ctx context.Context, u string, n int) ([]Key, int, error) {
	var resp keysResponse
	status, err := c.do(ctx, http.MethodGet, u, nil, &resp)
	if err != nil {
		return nil, status, err
	}
	keys, err := c.keysFrom(resp, n, nil)
	return keys, status, err
}

func (c *Client) fetchPOST(ctx context.Context, u string, body []byte, want []string) ([]Key, int, error) {
	var resp keysResponse
	status, err := c.do(ctx, http.MethodPost, u, body, &resp)
	if err != nil {
		return nil, status, err
	}
	keys, err := c.keysFrom(resp, len(want), want)
	return keys, status, err
}

// keysFrom checks the box's answer: the right number of keys, valid distinct key_IDs, exactly the ones asked for, the right length
func (c *Client) keysFrom(resp keysResponse, n int, want []string) ([]Key, error) {
	if len(resp.Keys) != n {
		return nil, fmt.Errorf("etsi014: expected %d key(s), got %d", n, len(resp.Keys))
	}
	out := make([]Key, 0, n)
	seen := map[string]bool{}
	for _, k := range resp.Keys {
		if !ValidKeyID(k.ID) || seen[k.ID] {
			return nil, errors.New("etsi014: KMS returned a malformed or repeated key_ID")
		}
		seen[k.ID] = true
		if want != nil && !contains(want, k.ID) {
			return nil, fmt.Errorf("etsi014: got key_ID %s, which was not asked for", k.ID)
		}
		b, err := base64.StdEncoding.DecodeString(k.Key)
		if err != nil {
			return nil, errors.New("etsi014: key is not valid base64")
		}
		if len(b)*8 != c.cfg.KeyBits {
			return nil, fmt.Errorf("etsi014: key is %d bits, want %d", len(b)*8, c.cfg.KeyBits)
		}
		out = append(out, Key{ID: k.ID, Bytes: b})
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, u string, out any) error {
	_, err := c.do(ctx, http.MethodGet, u, nil, out)
	return err
}

func (c *Client) do(ctx context.Context, method, u string, reqBody []byte, out any) (int, error) {
	var rd io.Reader
	if reqBody != nil {
		rd = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("etsi014: %w", err)
	}
	defer resp.Body.Close()
	if resp.TLS != nil {
		c.recordTLS(resp.TLS)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("etsi014: reading response: %w", err)
	}
	defer wipe(body) // it held key material
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(body, &e)
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
		return resp.StatusCode, fmt.Errorf("etsi014: KMS answered %d: %s", resp.StatusCode, logx.Clean(e.Message))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return resp.StatusCode, fmt.Errorf("etsi014: decoding response: %w", err)
	}
	return resp.StatusCode, nil
}

// InfoOf describes a negotiated session
func InfoOf(cs *tls.ConnectionState) TLSInfo {
	return TLSInfo{
		Version:     tls.VersionName(cs.Version),
		KeyExchange: cs.CurveID.String(),
		Cipher:      tls.CipherSuiteName(cs.CipherSuite),
		PostQuantum: cs.CurveID == tls.X25519MLKEM768 || cs.CurveID == tls.SecP256r1MLKEM768 || cs.CurveID == tls.SecP384r1MLKEM1024,
		Resumed:     cs.DidResume,
	}
}

func (c *Client) recordTLS(cs *tls.ConnectionState) {
	info := InfoOf(cs)
	c.mu.Lock()
	c.tlsInfo = info
	c.mu.Unlock()
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ValidKeyID accepts what ETSI 014 KMSes issue, UUIDs and the like, and rejects anything that could smuggle text into logs or URLs
func ValidKeyID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}
