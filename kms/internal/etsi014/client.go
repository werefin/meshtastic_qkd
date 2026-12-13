// Package etsi014 fetches fresh keys from a QKD box's KMS over ETSI GS QKD 014, mutual TLS only
//
// The master SAE calls enc_keys and gets a new key plus its key_ID; the slave SAE calls dec_keys with that key_ID and gets the same key out of
// its own box. Paths: {base}/{slave_SAE_ID}/enc_keys and {base}/{master_SAE_ID}/dec_keys, so in both cases the path names the other side
package etsi014

import (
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
	Timeout        time.Duration
}

type Key struct {
	ID    string
	Bytes []byte
}

// Status is the ETSI 014 status response, stored_key_count is the box's key stock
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
}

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
		MinVersion:   tls.VersionTLS12,
		ServerName:   cfg.ServerName,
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
	tc, err := TLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{
		cfg:  cfg,
		base: strings.TrimSuffix(cfg.URL, "/") + "/" + url.PathEscape(cfg.RemoteSAE),
		hc: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				TLSClientConfig:     tc,
				Proxy:               nil, // never through a proxy taken from the environment
				IdleConnTimeout:     30 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
			// A redirect would carry the client certificate somewhere else
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	err := c.get(ctx, c.base+"/status", &st)
	if err == nil && st.KeySize > 0 {
		c.mu.Lock()
		c.defaultBits = st.KeySize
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

// EncKeys asks for n new keys in one request, as master; size is sent only if the box's default differs, some KMS builds reject the parameter
func (c *Client) EncKeys(ctx context.Context, n int) ([]Key, error) {
	c.mu.Lock()
	def := c.defaultBits
	c.mu.Unlock()
	if def == 0 {
		if st, err := c.Status(ctx); err == nil {
			def = st.KeySize
		}
	}
	u := fmt.Sprintf("%s/enc_keys?number=%d", c.base, n)
	if def != c.cfg.KeyBits {
		u += fmt.Sprintf("&size=%d", c.cfg.KeyBits)
	}
	return c.fetch(ctx, u, n, "")
}

// DecKey fetches the key the master was given, by key_ID, as slave
func (c *Client) DecKey(ctx context.Context, keyID string) (Key, error) {
	if !ValidKeyID(keyID) {
		return Key{}, errors.New("etsi014: malformed key_ID")
	}
	keys, err := c.fetch(ctx, c.base+"/dec_keys?key_ID="+url.QueryEscape(keyID), 1, keyID)
	if err != nil {
		return Key{}, err
	}
	return keys[0], nil
}

func (c *Client) fetch(ctx context.Context, u string, n int, want string) ([]Key, error) {
	var resp struct {
		Keys []struct {
			ID  string `json:"key_ID"`
			Key string `json:"key"`
		} `json:"keys"`
	}
	if err := c.get(ctx, u, &resp); err != nil {
		return nil, err
	}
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
		if want != "" && k.ID != want {
			return nil, fmt.Errorf("etsi014: asked for key_ID %s, got %s", want, k.ID)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("etsi014: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("etsi014: reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(body, &e)
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("etsi014: KMS answered %d: %s", resp.StatusCode, logx.Clean(e.Message))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("etsi014: decoding response: %w", err)
	}
	return nil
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
