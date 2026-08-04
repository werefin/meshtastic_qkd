// Command qkdkey takes one key from the QKD pool and prints it in the form Meshtastic CLI wants, so it can become the channel's AES-256 key
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"

	qkdlog "qkdmesh/internal/log"
	"qkdmesh/internal/mesh"
	"qkdmesh/internal/qkdpool"
)

var lg *qkdlog.Logger

func main() {
	csvPath := flag.String("csv", qkdpool.DefaultCSV, "key pool CSV")
	poolKey := flag.String("pool-key", qkdpool.DefaultPoolKey, "pool wrapping key")
	statePath := flag.String("state", qkdpool.DefaultState, "file remembering which key is next")
	keyID := flag.String("key-id", "", "re-print this existing key_ID instead of consuming a new key")
	channel := flag.Uint("channel", 0, "Meshtastic channel index for the printed commands")
	name := flag.String("channel-name", "qkd", "channel name to set alongside the PSK")
	alice := flag.String("alice", "auto", `first node's device; "auto" finds it by USB serial`)
	bob := flag.String("bob", "auto", `second node's device; "auto" finds it by USB serial`)
	quiet := flag.Bool("quiet", false, "print only the base64 key")
	envOut := flag.Bool("env", false, "print shell assignments for eval: key, key_ID and both node paths")
	devicesOnly := flag.Bool("devices", false, "print only the detected node paths; does not touch the key pool")
	flag.Parse()

	// Scripted modes have their stdout parsed, so the log stays off
	scripted := *quiet || *envOut || *devicesOnly
	lg = qkdlog.To(logWriter(scripted), "QKDKEY", fmt.Sprint(os.Getpid()))

	// Device lookup must not consume a key: --verify only inspects the radios
	if *devicesOnly {
		printNodes(resolveDevices(*alice, *bob))
		return
	}

	lg.Info(qkdlog.TagPool, "loading key pool from %s", *csvPath)
	pool, err := qkdpool.Load(qkdpool.Config{
		CSVPath:     *csvPath,
		PoolKeyPath: *poolKey,
		StatePath:   *statePath,
	})
	if err != nil {
		fatal(qkdlog.TagPool, "%v", err)
	}
	lg.Info(qkdlog.TagPool, "pool loaded: %d keys total, %d unused", pool.Total(), pool.Remaining())

	key, err := takeKey(pool, *keyID)
	if err != nil {
		fatal(qkdlog.TagKey, "%v", err)
	}
	lg.Info(qkdlog.TagKey, "using key_ID %s (%d bytes, AES-256), %d keys remain unused",
		key.ID, len(key.Bytes), pool.Remaining())

	b64 := base64.StdEncoding.EncodeToString(key.Bytes)

	if *quiet {
		fmt.Println(b64)
		return
	}

	devices := resolveDevices(*alice, *bob)

	if *envOut {
		// eval $(go run ./cmd/qkdkey -env) keeps the key out of shell history
		fmt.Printf("QKD_KEY_ID='%s'\n", key.ID)
		fmt.Printf("QKD_KEY_B64='%s'\n", b64)
		printNodes(devices)
		return
	}

	printInstructions(key, b64, devices, *channel, *name)
}

func fatal(tag, format string, args ...any) {
	lg.Error(tag, format, args...)
	os.Exit(1)
}

// logWriter silences the log in scripted modes, whose stdout is parsed
func logWriter(scripted bool) io.Writer {
	if scripted {
		return io.Discard
	}
	return os.Stderr
}

func takeKey(pool *qkdpool.Pool, keyID string) (qkdpool.Key, error) {
	if keyID != "" {
		return pool.ByID(keyID)
	}
	return pool.Next()
}

// resolveDevices prefers stable by-id names: /dev/ttyACMn is assigned in plug order and moves on power cycle, copied command can hit the wrong radio
func resolveDevices(alice, bob string) []string {
	devices := []string{alice, bob}
	found, _ := mesh.DiscoverNodes()

	for i := range devices {
		switch {
		case devices[i] != "auto":
		case i < len(found):
			devices[i] = found[i].Path
		default:
			devices[i] = fmt.Sprintf("node %d not detected, plug it in", i+1)
		}
	}
	return devices
}

// printNodes is the contract provision.sh evals, so both modes emit it
func printNodes(devices []string) {
	fmt.Printf("QKD_NODE1='%s'\n", devices[0])
	fmt.Printf("QKD_NODE2='%s'\n", devices[1])
}

// printInstructions logs the key material and the two commands that load it
func printInstructions(key qkdpool.Key, b64 string, devices []string, channel uint, name string) {
	lg.Info(qkdlog.TagPSK, "base64 %s", b64)
	lg.Info(qkdlog.TagPSK, "hex %s", hex.EncodeToString(key.Bytes))

	for i, device := range devices {
		lg.Info(qkdlog.TagPSK, "node %d: meshtastic --port %s --ch-index %d --ch-set psk base64:%s --ch-set name %s",
			i+1, device, channel, b64, name)
	}

	lg.Info(qkdlog.TagPSK, "run them one at a time, the link is down between them until both hold key_ID %s", key.ID)
	lg.Info(qkdlog.TagPSK, "then prove the link with: go run ./cmd/meshchat -key-id %s", key.ID)
}
