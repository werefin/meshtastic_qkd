## QKD-keyed Meshtastic

Takes a key from a QKD pool, loads it as the AES-256 channel key on two Seeed Wio Tracker L1 Pro nodes, and proves a message crosses the LoRa link under it. Go, standard library only.

```
cmd/qkdkey/       take a key from the pool, print it as a Meshtastic PSK
cmd/meshchat/     encrypt --> send over LoRa --> receive --> decrypt
internal/qkdpool/ read + unwrap keys/qkd_keys.csv using keys/.pool_key
internal/aesgcm/  AES-256-GCM
internal/mesh/    Meshtastic serial: framing, protobuf, handshake, discovery
internal/log/     timestamped, levelled, tagged log lines
```

### Quick start

```bash
./provision.sh
```

Takes a fresh key, writes it to both radios, verifies they agree, sends a test message. `./provision.sh <key_ID>` reuses a key; `./provision.sh --verify` reports what the radios hold.

Manually, if you prefer:

```bash
eval $(go run ./cmd/qkdkey -env)                 # key + key_ID + node paths
meshtastic --port $QKD_NODE1 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
go run ./cmd/meshchat -key-id $QKD_KEY_ID
```

Between the two writes the radios hold different keys and cannot talk. Close any other Meshtastic client first, one program per USB port.

### Setup

Both nodes need `EU_868` and the same modem preset:

```bash
pipx install "meshtastic[cli]"
sudo usermod -aG dialout $USER      # log out and back in

meshtastic --port <node> --set lora.region EU_868
meshtastic --port <node> --set lora.modem_preset LONG_FAST
meshtastic --port <node> --set telemetry.device_update_interval 3600
```

Region `UNSET` means the radio will not transmit. `EU_868` carries a firmware-enforced 10% duty cycle. Check the software without hardware: `go test ./...`

### Key pool

`keys/qkd_keys.csv` is a snapshot of the key pool, keys, columns `key_ID,key_b64`, each value `enc:` + base64(nonce ‖ AES-256-GCM ciphertext), unwrapped with `keys/.pool_key`. Keys are 32 bytes, exactly what a Meshtastic PSK wants. Protocol: BBM92.

Read-only; only file written is the cursor at `state/pool_cursor.json`.

Two things about this pool:

- It is wrapped **without** AAD binding, so it predates the current wrap scheme. Both forms are handled, but a ciphertext could be moved between rows
  undetected
- Taken as a snapshot deliberately: source system consumes keys by deleting row 0 and rewriting the file, which would shift our row cursor underneath us

### Seeing messages on the screen

`meshchat` sends on PortNum 256 (`PRIVATE_APP`), which has no device UI, and its payload is AES-GCM ciphertext. For something visible, send a normal text message, still QKD-protected, since the channel key is the QKD key:

```bash
meshtastic --port $QKD_NODE1 --sendtext "hello"
meshtastic --port $QKD_NODE2 --listen
```

| | `meshchat` (port 256) | `--sendtext` (port 1) |
|---|---|---|
| Visible on screen | no | yes |
| Channel encryption (QKD key) | yes | yes |
| Extra application-layer AES-GCM | yes | no |

### Field use

**Nothing has to stay attached**: the QKD key lives in each radio's flash and survives power off. The Pi and the laptop are only for provisioning and rotation, not for talking. The radios run on their own battery, so a full setup is two radios and two phones. Nothing else.

1. Provision once at base with `./provision.sh`
2. Unplug both radios
3. Pair each one to a phone over Bluetooth. Meshtastic app finds the node, and the pairing PIN appears **on the radio screen** because the nodes are set to `RANDOM_PIN` mode
4. Send and receive in the app as normal

Every packet on this channel is AES-256 encrypted under the QKD key, since that key is the channel key. A receiver without it still picks the transmission up on the same frequency, but cannot decrypt a byte of it. The key has no expiry and stays in place until the next provision.

To swap the key, bring both radios back to the host and run `./provision.sh` again. It takes about ten seconds.

### Rotation needs both radios at one host, and it reboots them

`provision.sh` writes the new key to both radios over USB, so both must be plugged into the same machine at that moment. This is a base station operation, not something that happens while the radios are deployed. Writing a channel PSK also **reboots the radio every time**, that is Meshtastic firmware behaviour, not this project, and a reboot drops any Bluetooth session in progress.

For scheduled rotation, keep both radios docked at a Pi and let `rotate.sh` re-key them, then take them out again. Keep the interval long, once a day by default, since this layer's cost is a reboot per cycle. See [../pi_guide.md](../pi_guide.md).

If you need QKD-protected traffic that rotates far more often than that, with zero reboots and zero effect on Bluetooth pairing, use `meshchat` directly instead of rewriting the channel. It picks a key purely in software on each run and never writes anything to the device, see "Seeing messages on the screen" above for the two layers this project has.

Rotating two separated radios from two different hosts would need both sides to agree on which key comes next without talking to each other, for example by deriving the pool index from the clock. That is not implemented.

### Frequent rotation with no reboot

```bash
./meshchat_rotate.sh          # every 5 minutes
./meshchat_rotate.sh 60       # every 60 seconds, the floor
```

Runs `meshchat` in a loop: takes the next unused key, sends a message from one radio to the other, confirms it decrypted, sleeps, repeats. Every cycle is a real round trip, so a run of clean `[OK]` lines is proof the QKD key, the app-layer encryption and the LoRa link are all still working, not just that a timer fired. Never writes to the channel, never reboots the radios, safe to run continuously alongside `rotate.sh`.

Uses its own cursor at `state/meshchat_cursor.json`, separate from `rotate.sh`'s `state/pool_cursor.json`, so the two loops can run at the same time without racing over which one advances the pool.

A failed cycle backs off, doubling the wait up to 8x the interval, then resets to normal on the next success, so a transient RF miss does not turn into a tight retry loop hammering the radios.

### Demonstrating that key is what protects the link

Run this only after the quick start passes:

```bash
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk random
go run ./cmd/meshchat -key-id $QKD_KEY_ID          # expect [ERR] TIMEOUT

meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
go run ./cmd/meshchat -key-id $QKD_KEY_ID          # expect [OK] PASS
```

Works, breaks when the key changes, works when the QKD key returns, with the
radios in range on the same frequency throughout.

**What this shows, and what it does not**: AES-256 key was distributed by QKD, and no RSA or ECDH was used to establish it. It is not information-theoretically secure: only a one-time pad inherits that from QKD. AES-256 is quantum-resistant, which is a weaker claim. The key sits readable in device flash, and one static key protects all traffic until you rotate. Provenance is a separate argument from the crypto: show the `key_ID` in both the tool output and the key pool, plus your QBER and key-rate readings.

Worth knowing if you write your own Meshtastic client:

- `want_config_id` is required to receive: firmware holds a new serial client in a "send nothing" state until it sees one. Sending works without it,
receiving does not
- sending node's stream must be drained: handshake makes the firmware dump its whole config over serial; if nothing reads it, the tty buffer fills, USB writes block, and the node stalls before transmitting. A drain-only listener must never block, or the stall just moves into your own goroutine
- `MeshPacket.id` and `hop_limit` must be set, as the reference Python client does. `hop_limit` 0 is never relayed, and a constant `id` defeats the
`(from, id)` deduplication receivers perform

### Troubleshooting

| Symptom | Cause |
|---|---|
| `permission denied` on the port | not in `dialout`, or no re-login since `usermod` |
| `device or resource busy` | another Meshtastic client holds the port |
| `[ERR] TIMEOUT` | mismatched region, preset or channel key; out of range; no antenna |
| `-debug` shows `packet (encrypted, or not a Data payload)` | packet crossed but the two channel keys differ |
| `no such file or directory` on a device that existed | node dropped off USB; tools find it by serial, so re-run |
| node disconnects repeatedly | power, bus-powered hubs and USB-C AV adapters brown out on transmit spikes |
| `pool key does not match this CSV` | `.pool_key` and `qkd_keys.csv` are from different machines |

For repeated disconnects, `journalctl -k \| grep -iE "TRACKER\|disconnect"` shows the USB path; if it repeats across different serial numbers, the port is at fault, not the radio.

`ttyACM` numbers are assigned in plug order, so both tools locate radios by USB serial via `/dev/serial/by-id`. `udev/99-wio-tracker.rules` gives shorter names if you want them.
