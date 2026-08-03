// Package config loads the single-Pi KMS configuration: one process, two
// SAE identities (Alice and Bob), two QKD REST endpoints, and two
// Meshtastic serial links (one per Wio Tracker).
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// MeshtasticLinkConfig configures one Wio Tracker's serial connection and
// optional QKD-to-channel-PSK push behavior.
type MeshtasticLinkConfig struct {
	Device  string `json:"device"`
	ToAddr  uint32 `json:"to_addr"`
	Channel uint64 `json:"channel"`

	// Experimental: also push each new QKD key directly into this
	// Meshtastic channel's PSK via the AdminMessage handshake, instead of
	// only relying on software AES-GCM over a private port number.
	// Requires 256-bit (32-byte) or 128-bit (16-byte) keys - our ETSI 014
	// keys are 32 bytes, so this always uses AES256 channel encryption.
	PushPSKToChannel bool   `json:"push_psk_to_channel"`
	PSKChannelIndex  uint32 `json:"psk_channel_index"` // usually 0 (primary channel)
	PSKChannelName   string `json:"psk_channel_name"`  // optional, cosmetic
}

type SAEConfig struct {
	Name        string `json:"name"`
	BaseURL     string `json:"base_url"`
	ClientCert  string `json:"client_cert"`
	ClientKey   string `json:"client_key"`
	CACert      string `json:"ca_cert"`
	LocalSAEID  string `json:"local_sae_id"`
	RemoteSAEID string `json:"remote_sae_id"`
	SkipVerify  bool   `json:"skip_verify_TESTING_ONLY"`

	Meshtastic MeshtasticLinkConfig `json:"meshtastic"`
}

type Config struct {
	Alice SAEConfig `json:"alice"`
	Bob   SAEConfig `json:"bob"`

	// QKDSource selects where keys come from: "etsi014" (default, polls
	// live QKD box endpoints per Alice/Bob config above) or "csv" (reads
	// a static, shared file of pre-generated keys instead - see CSV below).
	QKDSource string `json:"qkd_source"`

	// Only used when QKDSource == "csv". A single shared file: Alice
	// consumes rows sequentially, Bob looks keys up by ID in the same file.
	CSV struct {
		Path           string `json:"path"`
		Encoding       string `json:"encoding"`         // "base64" (default) or "hex"
		StatePath      string `json:"state_path"`       // persists "next unused row" index across restarts
		ValuePrefix    string `json:"value_prefix"`     // e.g. "enc:" if every value is tagged that way
		PoolKeyPath    string `json:"pool_key_path"`    // skQCI-style .pool_key file - enables real unwrap
		AllowAnyLength bool   `json:"allow_any_length"` // testing only - see qkdbox.CSVConfig docs
	} `json:"csv"`

	RotationIntervalSeconds int `json:"rotation_interval_seconds"`

	KeysStatePath string `json:"keys_state_path"`
	AuditLogPath  string `json:"audit_log_path"`

	ListenAddr string `json:"listen_addr"`
}

func (c Config) RotationInterval() time.Duration {
	if c.RotationIntervalSeconds <= 0 {
		return 5 * time.Minute
	}
	return time.Duration(c.RotationIntervalSeconds) * time.Second
}

func Load(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("config: reading %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("config: parsing %s: %w", path, err)
	}
	if c.Alice.Meshtastic.Device == "" || c.Bob.Meshtastic.Device == "" {
		return c, fmt.Errorf("config: both alice.meshtastic.device and bob.meshtastic.device are required")
	}
	if c.Alice.Meshtastic.Device == c.Bob.Meshtastic.Device {
		return c, fmt.Errorf("config: alice and bob must use different serial devices (got %q for both)", c.Alice.Meshtastic.Device)
	}
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8080"
	}
	if c.KeysStatePath == "" {
		c.KeysStatePath = "keys/active.json"
	}
	if c.AuditLogPath == "" {
		c.AuditLogPath = "logs/audit.jsonl"
	}
	if c.QKDSource == "" {
		c.QKDSource = "etsi014"
	}
	if c.QKDSource != "etsi014" && c.QKDSource != "csv" {
		return c, fmt.Errorf("config: qkd_source must be \"etsi014\" or \"csv\", got %q", c.QKDSource)
	}
	if c.QKDSource == "csv" && c.CSV.Path == "" {
		return c, fmt.Errorf("config: csv.path is required when qkd_source is \"csv\"")
	}
	if c.Alice.Name == "" {
		c.Alice.Name = "alice"
	}
	if c.Bob.Name == "" {
		c.Bob.Name = "bob"
	}
	return c, nil
}
