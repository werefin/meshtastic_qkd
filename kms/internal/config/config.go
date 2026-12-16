// Package config is /etc/qkdkms/config.json: unknown fields are rejected, so a typo cannot silently fall back to a default
package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const (
	RoleMaster = "master" // calls enc_keys on its box and drives the rotation
	RoleSlave  = "slave"  // calls dec_keys on its box with the key_ID master sends
	RoleBench  = "bench"  // one Pi, one box, two radios: every key from the box goes into both radios, for tests

	DefaultPort = "7845"
)

// Duration reads "10m", "90s", "0" from JSON
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"10m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

type KMS struct {
	Protocol       string `json:"protocol,omitempty"` // etsi014 (default) or skip
	URL            string `json:"url"`
	LocalSAE       string `json:"local_sae_id"`
	RemoteSAE      string `json:"remote_sae_id"`
	ServerName     string `json:"server_name,omitempty"`
	VerifyHostname *bool  `json:"verify_hostname,omitempty"`
	KeyBits        int    `json:"key_bits"`
	RequirePQ      bool   `json:"require_pq_tls,omitempty"` // refuse a TLS session with the box without the post-quantum hybrid key exchange
}

type Radio struct {
	Device         string `json:"device"`
	Device2        string `json:"device2,omitempty"` // bench only: the second radio
	Channel        int    `json:"channel"`
	ChannelName    string `json:"channel_name"`
	ControlChannel int    `json:"control_channel"`
	ControlName    string `json:"control_name"`
	HopLimit       int    `json:"hop_limit"` // 0: the two radios hear each other directly; 1-3 only with relays between the buildings
	Storage        string `json:"storage"`
	Scrub          *bool  `json:"scrub_flash,omitempty"`
	ParkOnExit     *bool  `json:"park_on_exit,omitempty"`
	Binary         string `json:"binary,omitempty"`
}

type Config struct {
	Role          string    `json:"role"`
	Interval      Duration  `json:"interval"`
	KMS           KMS       `json:"kms"`
	Radio         Radio     `json:"radio"`
	Peer          string    `json:"peer,omitempty"`           // other Pi as UDP host:port, only if the two networks route to each other
	Listen        string    `json:"listen,omitempty"`         // UDP listen address when peer is set
	PairingSecret string    `json:"pairing_secret,omitempty"` // hex, same on both Pis: makes the control channel confidential as well
	AppLayer      *bool     `json:"app_layer,omitempty"`      // a second QKD key per rotation for application messages, AES-256-GCM
	MaxKeyAge     *Duration `json:"max_key_age,omitempty"`
	CertsDir      string    `json:"certs_dir"`
	StateDir      string    `json:"state_dir"`
	StatusFile    string    `json:"status_file"`
}

func Default(role string) *Config {
	t := true
	return &Config{
		Role:       role,
		Interval:   Duration{2 * time.Minute},
		CertsDir:   "/etc/qkdkms/certs",
		StateDir:   "/var/lib/qkdkms",
		StatusFile: "/run/qkdkms/status.json",
		KMS:        KMS{KeyBits: 256, VerifyHostname: &t},
		Radio: Radio{Device: "auto", Channel: 0, ChannelName: "qkd", ControlChannel: 1, ControlName: "qkdctl",
			Storage: "ram", Scrub: &t, ParkOnExit: &t},
	}
}

func Load(path string) (*Config, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is writable by other users (mode %o), anyone could point it at another box: chmod 640", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe struct {
		Role string `json:"role"`
	}
	json.Unmarshal(b, &probe)
	c := Default(probe.Role)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

func (c *Config) Validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	if c.Role != RoleMaster && c.Role != RoleSlave && c.Role != RoleBench {
		bad("role must be %q, %q or %q", RoleMaster, RoleSlave, RoleBench)
	}
	if c.Role == RoleBench {
		r := c.Radio
		if r.Device == "" || r.Device == "auto" || r.Device2 == "" || r.Device2 == "auto" || r.Device == r.Device2 {
			bad("bench drives two radios: radio.device and radio.device2 must name two different serial devices (qkdradio list)")
		}
		if c.Peer != "" {
			bad("bench has no other Pi: leave peer empty")
		}
	}
	switch c.KMS.Protocol {
	case "", "etsi014", "skip":
	default:
		bad("kms.protocol must be etsi014 or skip")
	}
	if !strings.HasPrefix(c.KMS.URL, "https://") {
		bad("kms.url must be https: the box's ETSI 014 base, e.g. https://192.168.10.1/api/v1/keys, or its SKIP address")
	}
	if c.KMS.LocalSAE == "" || c.KMS.RemoteSAE == "" {
		bad("kms.local_sae_id and kms.remote_sae_id are required")
	}
	if c.KMS.KeyBits != 128 && c.KMS.KeyBits != 256 {
		bad("kms.key_bits must be 256 (AES-256) or 128 (AES-128)")
	}
	floor := 2 * time.Minute // over the radio a rotation costs a few seconds of airtime, EU_868 allows 10%
	if c.Peer != "" {
		floor = 30 * time.Second
		if _, _, err := net.SplitHostPort(c.Peer); err != nil {
			bad("peer must be host:port (%v)", err)
		}
	}
	if c.Interval.Duration < floor {
		bad("interval must be at least %s", floor)
	}
	if age := c.KeyMaxAge(); age > 0 && age < c.Interval.Duration+time.Minute {
		bad("max_key_age must be 0 (never) or longer than one interval plus a minute")
	}
	r := c.Radio
	if r.HopLimit < 0 || r.HopLimit > 7 {
		bad("radio.hop_limit must be 0..7")
	}
	if r.Storage != "ram" && r.Storage != "flash" {
		bad("radio.storage must be ram or flash")
	}
	if r.Channel < 0 || r.Channel > 7 {
		bad("radio.channel must be 0..7")
	}
	if r.ControlChannel < 0 || r.ControlChannel > 7 || r.ControlChannel == r.Channel {
		bad("radio.control_channel must be 0..7 and differ from radio.channel")
	}
	if (r.Channel > 0 && r.ChannelName == "") || (r.ControlChannel > 0 && r.ControlName == "") {
		bad("secondary channels need a name")
	}
	if c.PairingSecret != "" {
		if b, err := hex.DecodeString(c.PairingSecret); err != nil || len(b) < 16 {
			bad("pairing_secret must be at least 16 bytes in hex (openssl rand -hex 32)")
		}
	}
	if len(errs) > 0 {
		return errors.New("config: " + strings.Join(errs, "; "))
	}
	return nil
}

// KeyMaxAge is how long a key may stay in the radio without a successful rotation before the radio is parked on a random key, 0 never; the
// default, three intervals, fails closed when rotation stops while tolerating a missed cycle or two
func (c *Config) KeyMaxAge() time.Duration {
	if c.MaxKeyAge == nil {
		return 3 * c.Interval.Duration
	}
	return c.MaxKeyAge.Duration
}

// UsesSKIP is true when keys come over SKIP rather than ETSI GS QKD 014
func (c *Config) UsesSKIP() bool { return c.KMS.Protocol == "skip" }

func (c *Config) Secret() []byte {
	b, _ := hex.DecodeString(c.PairingSecret)
	return b
}

func (c *Config) ScrubOn() bool        { return c.Radio.Scrub == nil || *c.Radio.Scrub }
func (c *Config) AppLayerOn() bool     { return c.AppLayer == nil || *c.AppLayer }
func (c *Config) ParkOnExit() bool     { return c.Radio.ParkOnExit == nil || *c.Radio.ParkOnExit }
func (c *Config) VerifyHostname() bool { return c.KMS.VerifyHostname == nil || *c.KMS.VerifyHostname }

func (c *Config) Marshal() []byte {
	b, _ := json.MarshalIndent(c, "", "  ")
	return append(b, '\n')
}
