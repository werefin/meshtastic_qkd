// Command qkdpsk fetches ONE key from the configured QKD source and prints
// it in the formats the Meshtastic CLI accepts as a channel PSK, so you can
// key the LoRa link itself with QKD material before (or without) running the
// full KMS.
//
// It deliberately reuses the same internal/config and internal/qkdbox code the
// KMS uses, so what you paste into `meshtastic --ch-set psk ...` is byte-for-
// byte the key the KMS would have used - including the skQCI CSV unwrap path,
// which is not something you want to reproduce by hand with curl and openssl.
//
// This is a one-shot, manual step: the key it prints stays on the nodes until
// you change it again. Rotation only happens once the KMS is running with
// push_psk_to_channel enabled.
//
//	go run ./cmd/qkdpsk -config config.json
//	go run ./cmd/qkdpsk -config config.json -key-id <id>   # re-print a known key
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"

	"kms-go/internal/config"
	"kms-go/internal/qkdbox"
)

func main() {
	configPath := flag.String("config", "config.json", "path to the same config JSON the KMS uses")
	keyID := flag.String("key-id", "", "re-fetch this existing key_ID instead of consuming a new key")
	channel := flag.Uint("channel", 0, "Meshtastic channel index the printed commands target")
	channelName := flag.String("channel-name", "", "optional channel name to set alongside the PSK")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	alice, bob, err := buildKeySources(cfg)
	if err != nil {
		log.Fatalf("QKD key source init error: %v", err)
	}

	key, err := fetchKey(alice, bob, *keyID)
	if err != nil {
		log.Fatalf("fetching key: %v", err)
	}

	keyBytes, err := key.Bytes()
	if err != nil {
		log.Fatalf("decoding key material for key_ID %s: %v", key.KeyID, err)
	}

	cipher, err := describeLength(len(keyBytes))
	if err != nil {
		log.Fatalf("key_ID %s: %v", key.KeyID, err)
	}

	report(cfg, key.KeyID, keyBytes, cipher, *channel, *channelName)
}

// fetchKey mirrors what application.RotateNow does: take a new key as the
// master SAE (enc_keys), then fetch the SAME key_ID as the slave SAE
// (dec_keys) and verify the two sides really produced identical bytes. That
// cross-check is the whole point - it is what proves the key you are about to
// burn into both radios came from the QKD link and not from one endpoint's
// imagination.
func fetchKey(alice, bob qkdbox.KeySource, existingID string) (qkdbox.Key, error) {
	if existingID != "" {
		// Re-print an already-issued key: only the slave-side lookup applies.
		return bob.GetKeyByID(existingID)
	}

	key, err := alice.GetNewKey(1)
	if err != nil {
		return qkdbox.Key{}, fmt.Errorf("enc_keys (alice): %w", err)
	}

	confirmed, err := bob.GetKeyByID(key.KeyID)
	if err != nil {
		return qkdbox.Key{}, fmt.Errorf("dec_keys (bob) for key_ID %s: %w", key.KeyID, err)
	}

	aliceBytes, err := key.Bytes()
	if err != nil {
		return qkdbox.Key{}, fmt.Errorf("decoding alice's copy of key_ID %s: %w", key.KeyID, err)
	}
	bobBytes, err := confirmed.Bytes()
	if err != nil {
		return qkdbox.Key{}, fmt.Errorf("decoding bob's copy of key_ID %s: %w", key.KeyID, err)
	}
	if !bytes.Equal(aliceBytes, bobBytes) {
		return qkdbox.Key{}, fmt.Errorf(
			"key_ID %s: alice's and bob's copies DIFFER (%d vs %d bytes) - do not use this key",
			key.KeyID, len(aliceBytes), len(bobBytes))
	}

	return confirmed, nil
}

func buildKeySources(cfg config.Config) (alice, bob qkdbox.KeySource, err error) {
	switch cfg.QKDSource {
	case "csv":
		src, err := qkdbox.LoadCSVKeySource(qkdbox.CSVConfig{
			Path:           cfg.CSV.Path,
			Encoding:       cfg.CSV.Encoding,
			StatePath:      cfg.CSV.StatePath,
			ValuePrefix:    cfg.CSV.ValuePrefix,
			PoolKeyPath:    cfg.CSV.PoolKeyPath,
			AllowAnyLength: cfg.CSV.AllowAnyLength,
		})
		if err != nil {
			return nil, nil, err
		}
		return src, src, nil

	default: // "etsi014"
		aliceClient, err := newQKDClient(cfg.Alice)
		if err != nil {
			return nil, nil, fmt.Errorf("alice ETSI 014 client: %w", err)
		}
		bobClient, err := newQKDClient(cfg.Bob)
		if err != nil {
			return nil, nil, fmt.Errorf("bob ETSI 014 client: %w", err)
		}
		return aliceClient, bobClient, nil
	}
}

func newQKDClient(sae config.SAEConfig) (*qkdbox.Client, error) {
	return qkdbox.NewClient(qkdbox.ClientConfig{
		BaseURL:     sae.BaseURL,
		ClientCert:  sae.ClientCert,
		ClientKey:   sae.ClientKey,
		CACert:      sae.CACert,
		LocalSAEID:  sae.LocalSAEID,
		RemoteSAEID: sae.RemoteSAEID,
		SkipVerify:  sae.SkipVerify,
	})
}

// describeLength reports which channel cipher Meshtastic will select for a
// key of this size. Anything else is rejected outright rather than printed:
// the firmware treats a 1-byte psk as "use the default/simple key", so a
// short key would silently downgrade the link instead of failing loudly.
func describeLength(n int) (string, error) {
	switch n {
	case 32:
		return "AES256", nil
	case 16:
		return "AES128", nil
	default:
		return "", fmt.Errorf("key material is %d bytes; a Meshtastic PSK must be 16 or 32 bytes "+
			"(if this came from a CSV, check value_prefix / pool_key_path - the value may still be wrapped)", n)
	}
}

func report(cfg config.Config, keyID string, keyBytes []byte, cipher string, channel uint, channelName string) {
	b64 := base64.StdEncoding.EncodeToString(keyBytes)

	out := os.Stdout
	fmt.Fprintf(out, "\nQKD key for the Meshtastic channel PSK\n")
	fmt.Fprintf(out, "======================================\n\n")
	fmt.Fprintf(out, "  source    %s\n", cfg.QKDSource)
	fmt.Fprintf(out, "  key_ID    %s\n", keyID)
	fmt.Fprintf(out, "  length    %d bytes -> channel encryption will be %s\n", len(keyBytes), cipher)
	fmt.Fprintf(out, "  base64    %s\n", b64)
	fmt.Fprintf(out, "  hex       %s\n\n", hex.EncodeToString(keyBytes))

	nameArg := ""
	if channelName != "" {
		nameArg = fmt.Sprintf(" --ch-set name %s", channelName)
	}

	fmt.Fprintf(out, "Run BOTH of these, one per node, with only that node plugged in:\n\n")
	for _, node := range []struct{ label, device string }{
		{cfg.Alice.Name, cfg.Alice.Meshtastic.Device},
		{cfg.Bob.Name, cfg.Bob.Meshtastic.Device},
	} {
		fmt.Fprintf(out, "  # %s\n", node.label)
		fmt.Fprintf(out, "  meshtastic --port %s --ch-index %d --ch-set psk base64:%s%s\n\n",
			node.device, channel, b64, nameArg)
	}

	fmt.Fprintf(out, "The link is DOWN between the first command and the second - the nodes\n")
	fmt.Fprintf(out, "only share a key again once both have been set. Verify afterwards with:\n")
	fmt.Fprintf(out, "  meshtastic --port <device> --info | grep -A3 'Channels'\n\n")
	fmt.Fprintf(out, "Record key_ID %s: it is how you tell the QKD endpoints which key this was.\n\n", keyID)
}
