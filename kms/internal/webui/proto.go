// Package webui is the browser interface: an unprivileged HTTPS server that signs the operator in and forwards a fixed set of
// requests to qkdkms admin, the root helper, over a Unix socket only the web user can open
package webui

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
)

// Ops the web process forwards; anything else is refused before it reaches the helper
var Ops = map[string]bool{
	"status": true, "watch": true, "setup-info": true, "setup": true, "check": true,
	"certs-show": true, "certs-request": true, "certs-import": true, "certs-fetch": true, "certs-trust": true,
	"interval": true, "service": true, "send": true, "listen": true, "logs": true,
	"radios": true, "radio-info": true, "radio-scrub": true,
}

// Request is one call to the helper, one JSON line; secrets travel as []byte so both sides can wipe them
type Request struct {
	Op     string     `json:"op"`
	Setup  *SetupForm `json:"setup,omitempty"`
	Files  []File     `json:"files,omitempty"`
	Secret []byte     `json:"secret,omitempty"` // PKCS#12 password
	Text   string     `json:"text,omitempty"`
	Value  string     `json:"value,omitempty"`
	Flag   bool       `json:"flag,omitempty"`
}

type File struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// SetupForm is every setting the setup page offers; Pairing is keep, none, new or set (then PairingSecret)
type SetupForm struct {
	Role          string `json:"role"`
	KMS           string `json:"kms"`
	Protocol      string `json:"protocol"`
	LocalSAE      string `json:"local_sae"`
	RemoteSAE     string `json:"remote_sae"`
	Interval      string `json:"interval"`
	MaxKeyAge     string `json:"max_key_age"`
	RequirePQ     bool   `json:"require_pq"`
	AppLayer      bool   `json:"app_layer"`
	Device        string `json:"device"`
	Device2       string `json:"device2"` // bench only
	Channel       int    `json:"channel"`
	Control       int    `json:"control"`
	HopLimit      int    `json:"hop_limit"`
	KeysPort      string `json:"keysport"`
	IP            string `json:"ip"`
	Firewall      bool   `json:"firewall"`
	Peer          string `json:"peer"`
	Pairing       string `json:"pairing"`
	PairingSecret []byte `json:"pairing_secret,omitempty"`
}

// Wipe zeroes every secret the request carries
func (r *Request) Wipe() {
	wipe(r.Secret)
	for _, f := range r.Files {
		wipe(f.Data)
	}
	if r.Setup != nil {
		wipe(r.Setup.PairingSecret)
	}
}

// Event is one line back: a line of output, a result, or the end
type Event struct {
	Line string          `json:"line,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
	Done bool            `json:"done,omitempty"`
	OK   bool            `json:"ok,omitempty"`
	Err  string          `json:"err,omitempty"`
}

// Admin runs one request and hands each event to fn until the helper is done or ctx ends
type Admin interface {
	Do(ctx context.Context, req *Request, fn func(Event) error) error
}

// SocketAdmin reaches qkdkms admin through the Unix socket systemd listens on
type SocketAdmin string

func (p SocketAdmin) Do(ctx context.Context, req *Request, fn func(Event) error) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", string(p))
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	line := append(b, '\n')
	_, err = c.Write(line)
	wipe(line)
	wipe(b)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bufio.NewReaderSize(c, 64<<10))
	for {
		var ev Event
		if err := dec.Decode(&ev); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if fn(ev) != nil || ev.Done {
			return nil
		}
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
