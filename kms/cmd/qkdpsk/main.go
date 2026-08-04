// Command qkdpsk fetches one key from the configured QKD source and prints it
// in the formats the Meshtastic CLI accepts as a channel PSK
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"kms-go/internal/config"
	"kms-go/internal/qkdbox"
	kmslog "kms-go/internal/log"
)

var lg *kmslog.Logger

func main() {
	configPath := flag.String("config", "config.json", "path to the same config JSON the KMS uses")
	keyID := flag.String("key-id", "", "re-fetch this existing key_ID instead of consuming a new key")
	channel := flag.Uint("channel", 0, "Meshtastic channel index the printed commands target")
	channelName := flag.String("channel-name", "", "optional channel name to set alongside the PSK")
	flag.Parse()

	lg = kmslog.New("QKDPSK", fmt.Sprint(os.Getpid()))

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(kmslog.TagCfg, "config error: %v", err)
	}
	lg.Info(kmslog.TagCfg, "config %s loaded, key source %q", *configPath, cfg.QKDSource)

	alice, bob, err := qkdbox.BuildSources(cfg)
	if err != nil {
		fatal(kmslog.TagPool, "key source init: %v", err)
	}

	key, err := fetchKey(alice, bob, *keyID)
	if err != nil {
		fatal(kmslog.TagKey, "%v", err)
	}

	keyBytes, err := key.Bytes()
	if err != nil {
		fatal(kmslog.TagKey, "decoding key material for key_ID %s: %v", key.KeyID, err)
	}

	cipher, err := describeLength(len(keyBytes))
	if err != nil {
		fatal(kmslog.TagKey, "key_ID %s: %v", key.KeyID, err)
	}

	b64 := base64.StdEncoding.EncodeToString(keyBytes)
	lg.Info(kmslog.TagKey, "key_ID %s ready, %d bytes, channel encryption %s", key.KeyID, len(keyBytes), cipher)
	lg.Info(kmslog.TagPSK, "base64 %s", b64)
	lg.Info(kmslog.TagPSK, "hex    %s", hex.EncodeToString(keyBytes))

	printCommands(cfg, key.KeyID, b64, *channel, *channelName)
}

func fatal(tag, format string, args ...any) {
	lg.Error(tag, format, args...)
	os.Exit(1)
}

// fetchKey mirrors RotateNow: take a new key as the master SAE (enc_keys),
// then fetch the same key_ID as the slave SAE and check the two copies match
func fetchKey(alice, bob qkdbox.KeySource, existingID string) (qkdbox.Key, error) {
	if existingID != "" {
		lg.Info(kmslog.TagRequest, "dec_keys for existing key_ID %s", existingID)
		return bob.GetKeyByID(existingID)
	}

	lg.Info(kmslog.TagRequest, "enc_keys (alice) for a new key")
	key, err := alice.GetNewKey(1)
	if err != nil {
		return qkdbox.Key{}, fmt.Errorf("enc_keys (alice): %w", err)
	}

	lg.Info(kmslog.TagRequest, "dec_keys (bob) for key_ID %s", key.KeyID)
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
	lg.Info(kmslog.TagOK, "both SAEs returned identical bytes for key_ID %s", key.KeyID)

	return confirmed, nil
}

// describeLength reports which channel cipher Meshtastic selects for this size
func describeLength(n int) (string, error) {
	switch n {
	case 32:
		return "AES256", nil
	case 16:
		return "AES128", nil
	default:
		return "", fmt.Errorf("key material is %d bytes; a Meshtastic PSK must be 16 or 32 bytes "+
			"(if this came from a CSV, check value_prefix and pool_key_path, the value may still be wrapped)", n)
	}
}

// printCommands writes the copy-paste commands to stdout, kept separate from
// the log so it can be piped without the log lines
func printCommands(cfg config.Config, keyID, b64 string, channel uint, channelName string) {
	nameArg := ""
	if channelName != "" {
		nameArg = fmt.Sprintf(" --ch-set name %s", channelName)
	}

	for _, node := range []struct{ label, device string }{
		{cfg.Alice.Name, cfg.Alice.Meshtastic.Device},
		{cfg.Bob.Name, cfg.Bob.Meshtastic.Device},
	} {
		fmt.Printf("# %s\nmeshtastic --port %s --ch-index %d --ch-set psk base64:%s%s\n",
			node.label, node.device, channel, b64, nameArg)
	}

	lg.Info(kmslog.TagPSK, "run both commands above, one node at a time")
	lg.Info(kmslog.TagPSK, "the link is down between them until both hold key_ID %s", keyID)
}
