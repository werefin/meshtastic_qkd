## QKD-keyed Meshtastic

Uses quantum-distributed keys as the AES-256 encryption keys for a LoRa mesh. A key taken from a QKD pool becomes the Meshtastic channel key on two Seeed
Wio Tracker L1 Pro nodes, so every packet between them, including ordinary phone app messages, is encrypted under it.

Go, standard library only. Runs on a laptop or a Raspberry Pi.

### Layout

```
meshtastic_qkd/   the working system, proven on hardware
kms_rpi/          fuller KMS: dashboard, audit log, live ETSI GS QKD 014
pi_guide.md       Raspberry Pi setup and automatic rotation
```

Start with `meshtastic_qkd`. `kms_rpi` adds a web dashboard, a JSON-lines audit log and live key retrieval from QKD box endpoints over mutual TLS instead of a static pool file.

### Quick start

Two radios plugged in, then:

```bash
cd meshtastic_qkd
./provision.sh
```

It takes a fresh key from the pool, writes it into both radios, verifies they agree, and sends a test message over the air. After that the radios can be unplugged: the key lives in their flash and no computer is needed to use them. Full detail in [meshtastic_qkd/README.md](meshtastic_qkd/README.md).

### Hardware

Two Seeed Wio Tracker L1 Pro nodes running stock Meshtastic firmware, region `EU_868`, same modem preset. Nothing from this repo is installed on the
radios; both tools drive them over USB serial.

For rotation, a Raspberry Pi 3 or newer with both radios docked. See [pi_guide.md](pi_guide.md).

### What works

A message encrypted under a real QKD key crossing the LoRa link and decrypting on the far node, in about 1.3 seconds on `LONG_FAST`. Verified repeatedly on hardware.

Three firmware behaviours cost real time to find and are worth knowing if you write your own Meshtastic client:

- `want_config_id` must be sent on connect, or the firmware never streams packets back and the client can transmit but never receive
- the sending node's serial stream must be drained even when nothing reads it, or its config dump fills the buffer and the node stalls before it sends
- `MeshPacket.id` and `hop_limit` must be set on every packet

### What this is and is not

AES-256 key was distributed by QKD, and no RSA or ECDH was used to establish it, so there is nothing here for a future quantum computer to break retroactively. It is **not** information-theoretically secure, only a one-time pad inherits that property from QKD. AES-256 is quantum-resistant, which is a weaker and different claim. The key sits readable in device flash, and one key protects all traffic until it is rotated.

Provenance is a separate argument from cryptography: to show the keys are quantum in origin, present the `key_ID` in both the tool output and the key pool, together with your QBER and secret key rate readings.

### Key material

`keys/` holds the key pool and its wrapping key in both projects. Neither is committed; `.gitignore` covers `keys/`, `.pool_key`, `qkd_keys*.csv`, `config.json` and the certificate directories. Treat anything in `keys/` as secret.

### Logs

Every tool and script writes the same line format:

```
2026/08/04 11:53:53.950 [INFO] MESHCHAT[51098] [KEY] using key_ID 347cc7d6 (32 bytes, AES-256)
```

Tags: `POOL` `KEY` `PSK` `CFG` `REQ` `SND` `RCV` `CRY` `ROT` `OK` `ERR`.

### Tests

```bash
cd meshtastic_qkd && go test ./...     # crypto, protobuf, pool unwrap
cd kms_rpi && go run ./cmd/smoketest   # same ground, no hardware needed
```
