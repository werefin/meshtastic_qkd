// Package skip is a client for SKIP, the Secure Key Integration Protocol (draft-singh-skip): the initiator gets a new key and its keyId,
// the responder gets the same key by keyId; over TLS 1.3 with client certificates, the same rules as the etsi014 client
package skip

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/etsi014"
)

type Config struct {
	URL       string         // https://<key provider>[:port]
	LocalID   string         // this side's localSystemID, checked against the capabilities when set
	RemoteID  string         // remoteSystemID: the other side
	TLS       etsi014.Config // certificate, key, CA, server name, hostname check, post-quantum requirement
	KeyBits   int            // 256 for AES-256
	Transport http.RoundTripper
}

// Capabilities is the SKIP capabilities response
type Capabilities struct {
	Entropy        bool     `json:"entropy"`
	Key            bool     `json:"key"`
	Algorithm      string   `json:"algorithm"`
	LocalSystemID  string   `json:"localSystemID"`
	RemoteSystemID []string `json:"remoteSystemID"`
}

type Client struct {
	cfg  Config
	base string
	hc   *http.Client

	mu      sync.Mutex
	tlsInfo etsi014.TLSInfo
}

// New builds the client; Transport, when set, replaces the TLS 1.3 client and is meant for tests only
func New(cfg Config) (*Client, error) {
	if !strings.HasPrefix(cfg.URL, "https://") {
		return nil, errors.New("skip: key provider URL must be https")
	}
	if cfg.RemoteID == "" {
		return nil, errors.New("skip: remote system ID is required")
	}
	if cfg.KeyBits == 0 {
		cfg.KeyBits = 256
	}
	if cfg.KeyBits%8 != 0 {
		return nil, errors.New("skip: key size must be a multiple of 8 bits")
	}
	c := &Client{cfg: cfg, base: strings.TrimSuffix(cfg.URL, "/")}
	if cfg.Transport != nil {
		c.hc = &http.Client{Timeout: 30 * time.Second, Transport: cfg.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		return c, nil
	}
	hc, err := etsi014.HTTPClient(cfg.TLS)
	if err != nil {
		return nil, err
	}
	c.hc = hc
	return c, nil
}

func (c *Client) TLS() etsi014.TLSInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tlsInfo
}

func (c *Client) Capabilities(ctx context.Context) (Capabilities, error) {
	var cp Capabilities
	err := c.get(ctx, c.base+"/capabilities", &cp)
	return cp, err
}

// Status maps the capabilities onto the box status the rotation reports; SKIP reports no key buffer, so StoredKeyCount is -1
func (c *Client) Status(ctx context.Context) (etsi014.Status, error) {
	cp, err := c.Capabilities(ctx)
	if err != nil {
		return etsi014.Status{}, err
	}
	if !cp.Key {
		return etsi014.Status{}, errors.New("skip: the key provider does not serve keys")
	}
	if c.cfg.LocalID != "" && cp.LocalSystemID != c.cfg.LocalID {
		return etsi014.Status{}, fmt.Errorf("skip: key provider calls this side %q, expected %q", logx.Clean(cp.LocalSystemID), c.cfg.LocalID)
	}
	paired := false
	for _, pattern := range cp.RemoteSystemID {
		if ok, _ := path.Match(pattern, c.cfg.RemoteID); ok {
			paired = true
		}
	}
	if !paired {
		return etsi014.Status{}, fmt.Errorf("skip: key provider is not paired with %q", c.cfg.RemoteID)
	}
	return etsi014.Status{SourceKME: cp.LocalSystemID, TargetKME: c.cfg.RemoteID, MasterSAE: cp.LocalSystemID, SlaveSAE: c.cfg.RemoteID,
		KeySize: c.cfg.KeyBits, StoredKeyCount: -1}, nil
}

// EncKeys gets n new keys as initiator, one request each, as SKIP has no batch request
func (c *Client) EncKeys(ctx context.Context, n int) ([]etsi014.Key, error) {
	var out []etsi014.Key
	for i := 0; i < n; i++ {
		q := url.Values{"remoteSystemID": {c.cfg.RemoteID}, "size": {fmt.Sprint(c.cfg.KeyBits)}}
		k, err := c.key(ctx, c.base+"/key?"+q.Encode(), "")
		if err != nil {
			wipeKeys(out)
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// DecKey gets the key the initiator was given, by keyId, as responder
func (c *Client) DecKey(ctx context.Context, keyID string) (etsi014.Key, error) {
	if !etsi014.ValidKeyID(keyID) {
		return etsi014.Key{}, errors.New("skip: malformed keyId")
	}
	q := url.Values{"remoteSystemID": {c.cfg.RemoteID}}
	return c.key(ctx, c.base+"/key/"+url.PathEscape(keyID)+"?"+q.Encode(), keyID)
}

func (c *Client) DecKeys(ctx context.Context, ids []string) ([]etsi014.Key, error) {
	var out []etsi014.Key
	for _, id := range ids {
		k, err := c.DecKey(ctx, id)
		if err != nil {
			wipeKeys(out)
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// key fetches one key and checks it: a valid keyId, the one asked for if any, a hex key of exactly the configured size
func (c *Client) key(ctx context.Context, u, want string) (etsi014.Key, error) {
	var resp struct {
		KeyID string `json:"keyId"`
		Key   string `json:"key"`
	}
	if err := c.get(ctx, u, &resp); err != nil {
		return etsi014.Key{}, err
	}
	if !etsi014.ValidKeyID(resp.KeyID) {
		return etsi014.Key{}, errors.New("skip: key provider returned a malformed keyId")
	}
	if want != "" && resp.KeyID != want {
		return etsi014.Key{}, fmt.Errorf("skip: asked for keyId %s, got %s", want, resp.KeyID)
	}
	b, err := hex.DecodeString(resp.Key)
	if err != nil {
		return etsi014.Key{}, errors.New("skip: key is not valid hex")
	}
	if len(b)*8 != c.cfg.KeyBits {
		wipe(b)
		return etsi014.Key{}, fmt.Errorf("skip: key is %d bits, want %d", len(b)*8, c.cfg.KeyBits)
	}
	return etsi014.Key{ID: resp.KeyID, Bytes: b}, nil
}

func (c *Client) get(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("skip: %w", err)
	}
	defer resp.Body.Close()
	if resp.TLS != nil {
		info := etsi014.InfoOf(resp.TLS)
		c.mu.Lock()
		c.tlsInfo = info
		c.mu.Unlock()
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("skip: reading response: %w", err)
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
		return fmt.Errorf("skip: key provider answered %d: %s", resp.StatusCode, logx.Clean(e.Message))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("skip: decoding response: %w", err)
	}
	return nil
}

func wipeKeys(keys []etsi014.Key) {
	for _, k := range keys {
		wipe(k.Bytes)
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
