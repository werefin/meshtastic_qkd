// Package qkdbox implements a client for the ETSI GS QKD 014 REST API, which
// is what the QKD box's KMS exposes for key retrieval.
//
// Two roles per key:
//   - MASTER SAE:  GET {base}/{slave_SAE_ID}/enc_keys   -> new key + key_ID
//     The key_ID must then travel to the peer over the existing classical
//     control channel so it can fetch the identical key.
//   - SLAVE SAE:   GET {base}/{master_SAE_ID}/dec_keys?key_ID=<id>
//
// Auth: assumed mutual TLS (client cert+key, verified against the KMS's CA),
// which matches the QKD box cert setup already in use (generate_certs.sh /
// deploy_group.sh, EC/ECDSA P-256). If your deployment uses a different
// auth scheme, only NewClient needs to change.
package qkdbox

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"
)

type Key struct {
	KeyID  string `json:"key_ID"`
	KeyB64 string `json:"key"`
}

// Bytes decodes the base64 key material.
func (k Key) Bytes() ([]byte, error) {
	return base64.StdEncoding.DecodeString(k.KeyB64)
}

type keysResponse struct {
	Keys []Key `json:"keys"`
}

type Client struct {
	baseURL     string // e.g. https://10.0.0.5:8443/api/v1/keys
	localSAEID  string
	remoteSAEID string
	httpClient  *http.Client
}

type ClientConfig struct {
	BaseURL     string
	ClientCert  string // path to PEM client cert
	ClientKey   string // path to PEM client private key
	CACert      string // path to PEM CA cert that signed the KMS's server cert
	LocalSAEID  string
	RemoteSAEID string
	Timeout     time.Duration
	SkipVerify  bool // set true only for lab testing against a self-signed KMS
}

func NewClient(cfg ClientConfig) (*Client, error) {
	cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("qkdbox: loading client cert/key: %w", err)
	}

	caPEM, err := os.ReadFile(cfg.CACert)
	if err != nil {
		return nil, fmt.Errorf("qkdbox: reading CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("qkdbox: failed to parse CA cert at %s", cfg.CACert)
	}

	tlsCfg := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		RootCAs:            pool,
		InsecureSkipVerify: cfg.SkipVerify,
		MinVersion:         tls.VersionTLS12,
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	return &Client{
		baseURL:     cfg.BaseURL,
		localSAEID:  cfg.LocalSAEID,
		remoteSAEID: cfg.RemoteSAEID,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	}, nil
}

// GetNewKey calls enc_keys as the MASTER SAE and returns a fresh key.
// The returned Key.KeyID must be sent to the peer over your existing
// control channel before it can call GetKeyByID with the same ID.
func (c *Client) GetNewKey(numberOfKeys int) (Key, error) {
	u := fmt.Sprintf("%s/%s/enc_keys", c.baseURL, url.PathEscape(c.remoteSAEID))
	if numberOfKeys < 1 {
		numberOfKeys = 1
	}
	u += fmt.Sprintf("?number=%d", numberOfKeys)

	resp, err := c.httpClient.Get(u)
	if err != nil {
		return Key{}, fmt.Errorf("qkdbox: enc_keys request failed: %w", err)
	}
	defer resp.Body.Close()

	return firstKeyFromResponse(resp, "")
}

// GetKeyByID calls dec_keys as the SLAVE SAE, given a key_ID received
// out-of-band from the master.
func (c *Client) GetKeyByID(keyID string) (Key, error) {
	u := fmt.Sprintf("%s/%s/dec_keys?key_ID=%s",
		c.baseURL, url.PathEscape(c.remoteSAEID), url.QueryEscape(keyID))

	resp, err := c.httpClient.Get(u)
	if err != nil {
		return Key{}, fmt.Errorf("qkdbox: dec_keys request failed: %w", err)
	}
	defer resp.Body.Close()

	return firstKeyFromResponse(resp, keyID)
}

func firstKeyFromResponse(resp *http.Response, expectKeyID string) (Key, error) {
	if resp.StatusCode != http.StatusOK {
		return Key{}, fmt.Errorf("qkdbox: KMS returned HTTP %d", resp.StatusCode)
	}

	var parsed keysResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return Key{}, fmt.Errorf("qkdbox: decoding KMS response: %w", err)
	}
	if len(parsed.Keys) == 0 {
		return Key{}, fmt.Errorf("qkdbox: KMS response contained no keys")
	}

	k := parsed.Keys[0]
	if k.KeyID == "" || k.KeyB64 == "" {
		return Key{}, fmt.Errorf("qkdbox: malformed key entry in KMS response")
	}
	if expectKeyID != "" && k.KeyID != expectKeyID {
		return Key{}, fmt.Errorf("qkdbox: KMS returned key_ID %s, expected %s", k.KeyID, expectKeyID)
	}
	return k, nil
}
