// Command meshchat encrypts a message under a QKD key, sends it over LoRa
// from one Wio Tracker, receives it on the other and decrypts it
//
//	go run ./cmd/meshchat -key-id <uuid>
//	go run ./cmd/meshchat -mode listen -key-id <uuid>
//	go run ./cmd/meshchat -mode send   -key-id <uuid> -text "hello"
//
// This is a second AES-256-GCM layer on top of the Meshtastic channel's own
// encryption; with the same key loaded as the channel PSK, both are QKD-keyed
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"qkdmesh/internal/aesgcm"
	qkdlog "qkdmesh/internal/log"
	"qkdmesh/internal/mesh"
	"qkdmesh/internal/qkdpool"
)

// Local snapshot of the skQCI pool - see cmd/qkdkey/defaults.go
const (
	defaultCSV     = "keys/qkd_keys.csv"
	defaultPoolKey = "keys/.pool_key"
	defaultState   = "state/pool_cursor.json"
)

// lg is the top-level logger; per-node loggers derive from it with With so
// their writes stay serialized
var lg *qkdlog.Logger

type received struct {
	plaintext []byte
	err       error
}

func main() {
	mode := flag.String("mode", "demo", `"demo" (both radios here), "send", or "listen"`)
	alice := flag.String("alice", "auto", `sending node (demo mode); "auto" finds it by USB serial`)
	bob := flag.String("bob", "auto", `receiving node (demo mode); "auto" finds it by USB serial`)
	port := flag.String("port", "auto", `serial device (send/listen mode); "auto" finds it`)
	text := flag.String("text", "QKD-secured hello over LoRa", "message to send")
	keyID := flag.String("key-id", "", "key_ID to use; defaults to consuming the next unused key")
	channel := flag.Uint("channel", 0, "Meshtastic channel index")
	timeout := flag.Duration("timeout", 60*time.Second, "how long to wait for the message")
	csvPath := flag.String("csv", defaultCSV, "skQCI key pool CSV")
	poolKeyPath := flag.String("pool-key", defaultPoolKey, "skQCI .pool_key")
	statePath := flag.String("state", defaultState, "pool cursor state file")
	debug := flag.Bool("debug", false, "log every packet and frame the nodes send us")
	flag.Parse()

	lg = qkdlog.New("MESHCHAT", fmt.Sprint(os.Getpid()))
	lg.Info(qkdlog.TagCfg, "starting in %s mode, channel %d, timeout %s", *mode, *channel, *timeout)

	key := loadKey(*csvPath, *poolKeyPath, *statePath, *keyID)

	switch *mode {
	case "demo":
		// Picked by serial, so the same radio is always node 1
		runDemo(key, resolve(*alice, 0, 2), resolve(*bob, 1, 2), *text, uint32(*channel), *timeout, *debug)
	case "send":
		runSend(key, resolve(*port, 0, 1), *text, uint32(*channel))
	case "listen":
		runListen(key, resolve(*port, 0, 1), uint32(*channel), *timeout, *debug)
	default:
		fatal(qkdlog.TagCfg, "unknown -mode %q: use demo, send, or listen", *mode)
	}
}

func fatal(tag, format string, args ...any) {
	lg.Error(tag, format, args...)
	os.Exit(1)
}

// loadKey takes either a named key or the next unused one
func loadKey(csvPath, poolKeyPath, statePath, keyID string) qkdpool.Key {
	lg.Info(qkdlog.TagPool, "loading QKD key pool from %s", csvPath)

	pool, err := qkdpool.Load(qkdpool.Config{
		CSVPath: csvPath, PoolKeyPath: poolKeyPath, StatePath: statePath,
	})
	if err != nil {
		fatal(qkdlog.TagPool, "%v", err)
	}
	lg.Info(qkdlog.TagPool, "pool loaded: %d keys total, %d unused, unwrapped with %s",
		pool.Total(), pool.Remaining(), poolKeyPath)

	var key qkdpool.Key
	if keyID != "" {
		lg.Info(qkdlog.TagKey, "requesting existing key_ID %s (pool cursor unchanged)", keyID)
		key, err = pool.ByID(keyID)
	} else {
		lg.Info(qkdlog.TagKey, "requesting next unused key from pool")
		key, err = pool.Next()
	}
	if err != nil {
		fatal(qkdlog.TagKey, "%v", err)
	}

	lg.Info(qkdlog.TagKey, "using key_ID %s (%d bytes, AES-256), %d keys remain unused",
		key.ID, len(key.Bytes), pool.Remaining())
	return key
}

// resolve turns a device flag into a real path, logging which radio was picked
func resolve(flagValue string, index, want int) string {
	path, err := mesh.ResolveDevice(flagValue, index, want)
	if err != nil {
		fatal(qkdlog.TagCfg, "%v", err)
	}
	if flagValue == "auto" {
		lg.Info(qkdlog.TagCfg, "auto-detected node %d by USB serial: %s", index+1, nodeID(path))
	}
	return path
}

// nodeID is the USB serial for by-id paths, the device name otherwise
func nodeID(devicePath string) string {
	base := filepath.Base(devicePath)
	base = strings.TrimSuffix(base, "-if00")
	if i := strings.LastIndex(base, "_"); i >= 0 && i+1 < len(base) {
		return base[i+1:]
	}
	return base
}

// runDemo drives both radios: transmit on one, receive and decrypt on the other
func runDemo(key qkdpool.Key, alicePort, bobPort, text string, channel uint32, timeout time.Duration, debug bool) {
	if alicePort == bobPort {
		fatal(qkdlog.TagCfg, "-alice and -bob must be different devices (both are %s)", alicePort)
	}

	aliceBridge, closeAlice := openNode(alicePort, channel, "SENDER")
	defer closeAlice()
	bobBridge, closeBob := openNode(bobPort, channel, "RECEIVER")
	defer closeBob()

	inbox := make(chan received, 4)
	go listenFor(bobBridge, key, inbox, "RECEIVER", nodeID(bobPort), debug)

	// The sender's stream must be drained too: the handshake makes the firmware
	// dump its config, and an unread tty buffer stalls the node before it sends
	go listenFor(aliceBridge, key, nil, "SENDER", nodeID(alicePort), debug)

	// Let the receiver finish its config download so we aren't racing it
	lg.Info(qkdlog.TagCfg, "waiting 2s for both nodes to finish their config exchange")
	time.Sleep(2 * time.Second)

	blob, err := aesgcm.Encrypt(key.Bytes, []byte(text), []byte(key.ID))
	if err != nil {
		fatal(qkdlog.TagCrypto, "encrypting under key_ID %s: %v", key.ID, err)
	}
	lg.Info(qkdlog.TagCrypto, "encrypted %d bytes of plaintext into %d bytes (12B nonce + ciphertext + 16B GCM tag), AAD=key_ID",
		len(text), len(blob))

	fmt.Printf("\n  plaintext   %q (%d bytes)\n", text, len(text))
	fmt.Printf("  ciphertext  %s\n", hex.EncodeToString(blob))
	fmt.Printf("              ^ this is what goes over the air\n\n")

	if err := aliceBridge.Send(mesh.PortNumCiphertext, blob); err != nil {
		fatal(qkdlog.TagSend, "transmitting on port %d: %v", mesh.PortNumCiphertext, err)
	}
	lg.Info(qkdlog.TagSend, "transmitted %d bytes on port %d (PRIVATE_APP) via %s, awaiting reception for up to %s",
		len(blob), mesh.PortNumCiphertext, nodeID(alicePort), timeout)

	waitForMessage(inbox, key, text, timeout)
}

// waitForMessage blocks until our message arrives. Stale packets the node
// replays on reconnect are noise, not a verdict
func waitForMessage(inbox <-chan received, key qkdpool.Key, want string, timeout time.Duration) {
	deadline := time.After(timeout)
	undecryptable, mismatched := 0, 0

	for {
		select {
		case r := <-inbox:
			switch {
			case r.err != nil:
				undecryptable++
				lg.Warn(qkdlog.TagCrypto, "discarding packet that did not decrypt under key_ID %s (%d so far): %v",
					key.ID, undecryptable, r.err)
			case string(r.plaintext) != want:
				mismatched++
				lg.Warn(qkdlog.TagRecv, "discarding older buffered message (%d so far): %q",
					mismatched, string(r.plaintext))
			default:
				lg.Info(qkdlog.TagOK, "round trip complete under QKD key_ID %s", key.ID)
				fmt.Printf("\n  received    %q\n", string(r.plaintext))
				fmt.Printf("\nRESULT: PASS - the message crossed the LoRa link and decrypted under QKD key_ID %s\n\n", key.ID)
				return
			}

		case <-deadline:
			lg.Error(qkdlog.TagErr, "timed out after %s: %d packet(s) failed to decrypt, %d were older messages",
				timeout, undecryptable, mismatched)
			fmt.Printf("\nRESULT: TIMEOUT - our message did not arrive within %s.\n", timeout)
			if undecryptable > 0 || mismatched > 0 {
				fmt.Printf("(Traffic did arrive, so the radio link works - suspect the key, not the RF path.)\n")
			}
			fmt.Printf("Check: both nodes on the same region and modem preset, both holding the same\n")
			fmt.Printf("channel PSK, antennas attached, and no other Meshtastic client on either port.\n\n")
			os.Exit(1)
		}
	}
}

func runSend(key qkdpool.Key, port, text string, channel uint32) {
	bridge, closePort := openNode(port, channel, "SENDER")
	defer closePort()

	// Same as runDemo: the config dump needs somewhere to go
	go listenFor(bridge, key, nil, "SENDER", nodeID(port), false)

	blob, err := aesgcm.Encrypt(key.Bytes, []byte(text), []byte(key.ID))
	if err != nil {
		fatal(qkdlog.TagCrypto, "encrypting: %v", err)
	}
	lg.Info(qkdlog.TagCrypto, "encrypted %d bytes into %d bytes under key_ID %s", len(text), len(blob), key.ID)

	if err := bridge.Send(mesh.PortNumCiphertext, blob); err != nil {
		fatal(qkdlog.TagSend, "transmitting: %v", err)
	}
	lg.Info(qkdlog.TagSend, "transmitted %d bytes on port %d via %s", len(blob), mesh.PortNumCiphertext, nodeID(port))

	fmt.Printf("\n  plaintext   %q\n  ciphertext  %s\n", text, hex.EncodeToString(blob))
	fmt.Printf("\nSent under key_ID %s. Decrypt it on the other side with:\n", key.ID)
	fmt.Printf("  go run ./cmd/meshchat -mode listen -key-id %s\n\n", key.ID)
}

func runListen(key qkdpool.Key, port string, channel uint32, timeout time.Duration, debug bool) {
	bridge, closePort := openNode(port, channel, "RECEIVER")
	defer closePort()

	inbox := make(chan received, 4)
	go listenFor(bridge, key, inbox, "RECEIVER", nodeID(port), debug)

	lg.Info(qkdlog.TagRecv, "listening on port %d for up to %s", mesh.PortNumCiphertext, timeout)

	deadline := time.After(timeout)
	for {
		select {
		case r := <-inbox:
			if r.err != nil {
				lg.Warn(qkdlog.TagCrypto, "packet did not decrypt under key_ID %s: %v", key.ID, r.err)
				continue
			}
			lg.Info(qkdlog.TagOK, "decrypted message under key_ID %s", key.ID)
			fmt.Printf("\n  received    %q   (key_ID %s)\n\n", string(r.plaintext), key.ID)
		case <-deadline:
			fatal(qkdlog.TagErr, "timed out after %s with nothing decryptable received", timeout)
		}
	}
}

// openNode opens a port, performs the handshake, returns a bridge and closer
func openNode(device string, channel uint32, role string) (*mesh.Bridge, func()) {
	id := nodeID(device)
	lg.Info(qkdlog.TagCfg, "%s: opening serial port %s", role, device)

	f, err := mesh.OpenSerial(device)
	if err != nil {
		fatal(qkdlog.TagCfg, "%v", err)
	}

	bridge := mesh.NewBridge(f, mesh.Config{Channel: channel})

	// Without this the firmware never streams anything back
	nonce := uint32(time.Now().UnixNano())
	if err := bridge.StartClientSession(nonce); err != nil {
		f.Close()
		fatal(qkdlog.TagCfg, "handshake with %s failed: %v", id, err)
	}
	lg.Info(qkdlog.TagCfg, "%s[%s] ready: want_config_id=%d sent, channel index %d", role, id, nonce, channel)

	return bridge, func() {
		lg.Info(qkdlog.TagCfg, "%s[%s] closing serial port", role, id)
		f.Close()
	}
}

// listenFor decrypts packets on our port into inbox; a nil inbox drains only
func listenFor(bridge *mesh.Bridge, key qkdpool.Key, inbox chan<- received, role, id string, debug bool) {
	nl := lg.With(role, id)

	var onOther func([]byte)
	if debug {
		onOther = func(frame []byte) {
			nl.Info(qkdlog.TagRecv, "frame: %s", mesh.FrameSummary(frame))
		}
	}

	err := bridge.ReceiveLoop(func(portNum uint64, payload []byte) {
		if portNum != mesh.PortNumCiphertext {
			if debug {
				nl.Info(qkdlog.TagRecv, "packet on port %d (%d bytes) - not ours", portNum, len(payload))
			}
			return
		}
		nl.Info(qkdlog.TagRecv, "ciphertext packet on port %d (%d bytes)", portNum, len(payload))

		plaintext, err := aesgcm.Decrypt(key.Bytes, payload, []byte(key.ID))
		if err == nil {
			nl.Info(qkdlog.TagCrypto, "decrypted %d bytes under key_ID %s, GCM tag verified", len(plaintext), key.ID)
		}
		if inbox == nil {
			// Never block: a full channel would stop this loop reading the port,
			// which is the stall this listener exists to prevent
			return
		}
		inbox <- received{plaintext: plaintext, err: err}
	}, onOther)

	nl.Warn(qkdlog.TagErr, "receive loop ended: %v", err)
}
