# QKD-keyed Meshtastic

Takes a key from an skQCI QKD pool, loads it as the AES-256 channel key on two
Seeed Wio Tracker L1 Pro nodes, and proves a message crosses the LoRa link
under it. Go, standard library only.

```
cmd/qkdkey/       take a key from the pool, print it as a Meshtastic PSK
cmd/meshchat/     encrypt -> send over LoRa -> receive -> decrypt
internal/qkdpool/ read + unwrap keys/qkd_keys.csv using keys/.pool_key
internal/aesgcm/  AES-256-GCM
internal/mesh/    Meshtastic serial: framing, protobuf, handshake, discovery
internal/log/     timestamped, levelled, tagged log lines
```

## Quick start

```bash
./provision.sh
```

Takes a fresh key, writes it to both radios, verifies they agree, sends a test
message. `./provision.sh <key_ID>` reuses a key; `./provision.sh --verify`
reports what the radios hold.

Manually, if you prefer:

```bash
eval $(go run ./cmd/qkdkey -env)                 # key + key_ID + node paths
meshtastic --port $QKD_NODE1 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
go run ./cmd/meshchat -key-id $QKD_KEY_ID
```

Between the two writes the radios hold different keys and cannot talk. Close
any other Meshtastic client first, one program per USB port.

## Setup

Both nodes need `EU_868` (correct for Italy and Slovakia; there is no
per-country EU region) and the same modem preset:

```bash
pipx install "meshtastic[cli]"
sudo usermod -aG dialout $USER      # log out and back in

meshtastic --port <node> --set lora.region EU_868
meshtastic --port <node> --set lora.modem_preset LONG_FAST
meshtastic --port <node> --set telemetry.device_update_interval 3600
```

Region `UNSET` means the radio will not transmit. `EU_868` carries a
firmware-enforced 10% duty cycle.

Flashing from scratch (nRF52840): double-press RESET, a USB drive appears,
copy the `.uf2` for **Seeed Wio Tracker L1 Pro** from
<https://flasher.meshtastic.org> onto it.

Check the software without hardware: `go test ./...`

## Key pool

`keys/qkd_keys.csv` is a snapshot of the skQCI pool, 24,322 keys, columns
`key_ID,key_b64`, each value `enc:` + base64(nonce ‖ AES-256-GCM ciphertext),
unwrapped with `keys/.pool_key`. Keys are 32 bytes, exactly what a Meshtastic
PSK wants. Protocol: BBM92.

Read-only; the only file written is the cursor at `state/pool_cursor.json`.

Two things about this pool:

- It is wrapped **without** AAD binding, so it predates skQCI's current
  `_wrap_key`. Both forms are handled, but a ciphertext could be moved between
  rows undetected
- Taken as a snapshot deliberately: skQCI's `_pop_key` deletes row 0 and
  rewrites the file, which would shift our row cursor underneath us

## Seeing messages on the screen

`meshchat` sends on PortNum 256 (`PRIVATE_APP`), which has no device UI, and
its payload is AES-GCM ciphertext. For something visible, send a normal text
message, still QKD-protected, since the channel key *is* the QKD key:

```bash
meshtastic --port $QKD_NODE1 --sendtext "hello"
meshtastic --port $QKD_NODE2 --listen
```

| | `meshchat` (port 256) | `--sendtext` (port 1) |
|---|---|---|
| Visible on screen | no | **yes** |
| Channel encryption (QKD key) | yes | yes |
| Extra application-layer AES-GCM | yes | no |

## Autonomous operation

Once provisioned the key is in each radio's flash and survives power-off. No
computer needed: the phone app over Bluetooth (PIN `123456`), the screen, and
`--sendtext` all work, all encrypted under the QKD key.

**The radios cannot store the pool.** Meshtastic has 8 channel slots holding
one key each, and no mechanism to iterate a key set or re-key on a schedule.
So a node can communicate unattended but cannot rotate itself. Automatic
rotation needs a host, see [../pi_guide.md](../pi_guide.md).

## Demonstrating that the key is what protects the link

Run this only after the quick start passes:

```bash
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk random
go run ./cmd/meshchat -key-id $QKD_KEY_ID          # expect TIMEOUT

meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
go run ./cmd/meshchat -key-id $QKD_KEY_ID          # expect PASS
```

Works, breaks when the key changes, works when the QKD key returns, with the
radios in range on the same frequency throughout.

**What this shows, and what it does not.** The AES-256 key was distributed by
QKD, and no RSA or ECDH was used to establish it. It is *not*
information-theoretically secure: only a one-time pad inherits that from QKD.
AES-256 is quantum-resistant, which is a weaker claim. The key sits readable
in device flash, and one static key protects all traffic until you rotate.
Provenance is a separate argument from the crypto: show the `key_ID` in both
the tool output and the skQCI pool, plus your QBER and key-rate readings.

## Three things that broke this on real hardware

Worth knowing if you write your own Meshtastic client.

**1. `want_config_id` is required to receive.** The firmware holds a new serial
client in a "send nothing" state until it sees one. Sending works without it,
receiving does not.

**2. The sending node's stream must be drained.** That handshake makes the
firmware dump its whole config over serial; if nothing reads it, the tty buffer
fills, USB writes block, and the node stalls before transmitting. A drain-only
listener must never block, or the stall just moves into your own goroutine.

**3. `MeshPacket.id` and `hop_limit` must be set,** as the reference Python
client does. `hop_limit` 0 is never relayed, and a constant `id` defeats the
`(from, id)` deduplication receivers perform.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `permission denied` on the port | not in `dialout`, or no re-login since `usermod` |
| `device or resource busy` | another Meshtastic client holds the port |
| `RESULT: TIMEOUT` | mismatched region, preset or channel key; out of range; no antenna |
| `-debug` shows `packet (encrypted, or not a Data payload)` | packet crossed but the two channel keys differ |
| `no such file or directory` on a device that existed | node dropped off USB; tools find it by serial, so re-run |
| A node disconnects repeatedly | power, bus-powered hubs and USB-C AV adapters brown out on transmit spikes |
| `pool key does not match this CSV` | `.pool_key` and `qkd_keys.csv` are from different machines |

For repeated disconnects, `journalctl -k \| grep -iE "TRACKER\|disconnect"` shows
the USB path; if it repeats across different serial numbers, the port is at
fault, not the radio.

`ttyACM` numbers are assigned in plug order, so both tools locate radios by USB
serial via `/dev/serial/by-id`. `udev/99-wio-tracker.rules` gives shorter names
if you want them.
