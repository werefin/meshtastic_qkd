// Command qkdkey takes one key from the skQCI QKD pool and prints it in the
// form the Meshtastic CLI wants, so you can make a real QKD key the AES-256
// key protecting the LoRa link between two Wio Trackers.
//
//	go run ./cmd/qkdkey                      # take the next unused key
//	go run ./cmd/qkdkey -key-id <uuid>       # re-print a key you already used
//	go run ./cmd/qkdkey -quiet               # print just the base64, for scripts
//
// The key is printed to your terminal, which means it lands in your scroll
// buffer. See the README's note on clearing shell history afterwards.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"

	"qkdmesh/internal/mesh"
	"qkdmesh/internal/qkdpool"
)

// resolveDevices turns the -alice/-bob flags into concrete paths, preferring
// stable /dev/serial/by-id names. /dev/ttyACMn is assigned in plug order and
// moves when a node is power-cycled, so a command copied from an earlier run
// can silently target the wrong radio.
func resolveDevices(alice, bob string) []string {
	devices := []string{alice, bob}

	if found, err := mesh.DiscoverNodes(); err == nil {
		for i := range devices {
			if devices[i] == "auto" && i < len(found) {
				devices[i] = found[i].Path
			}
		}
	}
	for i := range devices {
		if devices[i] == "auto" {
			devices[i] = fmt.Sprintf("<node %d not detected - plug it in>", i+1)
		}
	}
	return devices
}

func main() {
	log.SetFlags(0)

	csvPath := flag.String("csv", defaultCSV, "skQCI key pool CSV")
	poolKey := flag.String("pool-key", defaultPoolKey, "skQCI .pool_key wrapping key")
	statePath := flag.String("state", defaultState, "file remembering which key is next")
	keyID := flag.String("key-id", "", "re-print this existing key_ID instead of consuming a new key")
	channel := flag.Uint("channel", 0, "Meshtastic channel index for the printed commands")
	name := flag.String("channel-name", "qkd", "channel name to set alongside the PSK")
	alice := flag.String("alice", "auto", `first node's device; "auto" finds it by USB serial`)
	bob := flag.String("bob", "auto", `second node's device; "auto" finds it by USB serial`)
	quiet := flag.Bool("quiet", false, "print only the base64 key")
	envOut := flag.Bool("env", false, "print shell assignments for eval: key, key_ID and both node paths")
	devicesOnly := flag.Bool("devices", false, "print only the detected node paths; does not touch the key pool")
	flag.Parse()

	// Device lookup must not consume a key - it is used by --verify, which
	// only inspects what the radios already hold.
	if *devicesOnly {
		devices := resolveDevices(*alice, *bob)
		fmt.Printf("QKD_NODE1=%s\n", devices[0])
		fmt.Printf("QKD_NODE2=%s\n", devices[1])
		return
	}

	pool, err := qkdpool.Load(qkdpool.Config{
		CSVPath:     *csvPath,
		PoolKeyPath: *poolKey,
		StatePath:   *statePath,
	})
	if err != nil {
		log.Fatalf("%v", err)
	}

	var key qkdpool.Key
	if *keyID != "" {
		key, err = pool.ByID(*keyID)
	} else {
		key, err = pool.Next()
	}
	if err != nil {
		log.Fatalf("%v", err)
	}

	b64 := base64.StdEncoding.EncodeToString(key.Bytes)

	if *quiet {
		fmt.Println(b64)
		return
	}

	// Resolve the node paths up front - both the env output and the printed
	// commands need them.
	devices := resolveDevices(*alice, *bob)

	if *envOut {
		// Shell assignments, for: eval $(go run ./cmd/qkdkey -env)
		// Keeps the key out of your shell history and out of copy-paste.
		fmt.Printf("QKD_KEY_ID=%s\n", key.ID)
		fmt.Printf("QKD_KEY_B64=%s\n", b64)
		fmt.Printf("QKD_NODE1=%s\n", devices[0])
		fmt.Printf("QKD_NODE2=%s\n", devices[1])
		return
	}

	out := os.Stdout
	fmt.Fprintf(out, "\nQKD key for the Meshtastic channel PSK\n")
	fmt.Fprintf(out, "======================================\n\n")
	fmt.Fprintf(out, "  key_ID    %s\n", key.ID)
	fmt.Fprintf(out, "  length    %d bytes -> channel encryption will be AES256\n", len(key.Bytes))
	fmt.Fprintf(out, "  base64    %s\n", b64)
	fmt.Fprintf(out, "  hex       %s\n", hex.EncodeToString(key.Bytes))
	fmt.Fprintf(out, "  pool      %d of %d keys still unused\n\n", pool.Remaining(), pool.Total())

	fmt.Fprintf(out, "Run these one at a time, with only that node plugged in:\n\n")
	for _, node := range []struct{ label, device string }{{"node 1", devices[0]}, {"node 2", devices[1]}} {
		fmt.Fprintf(out, "  # %s\n", node.label)
		fmt.Fprintf(out, "  meshtastic --port %s --ch-index %d --ch-set psk base64:%s --ch-set name %s\n\n",
			node.device, *channel, b64, *name)
	}

	fmt.Fprintf(out, "Between the two commands the nodes hold different keys and cannot talk.\n")
	fmt.Fprintf(out, "That is expected. Then prove the link with:\n\n")
	fmt.Fprintf(out, "  go run ./cmd/meshchat -key-id %s\n\n", key.ID)
}
