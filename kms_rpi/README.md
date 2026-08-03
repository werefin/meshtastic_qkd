# QKD-Secured Meshtastic KMS (Go) - Single Pi, Dual Link

**One** Raspberry Pi 4 holds both SAE identities (Alice and Bob), talks to
both QKD box endpoints over **ETSI GS QKD 014**, and drives **two**
Wio Tracker L1 Pro nodes over USB serial (one per side of the link) using
two of the Pi 4's four native USB-A ports - no hub needed.

Because a single process already knows both sides' keys the moment it
fetches one - `enc_keys` on Alice's SAE, then `dec_keys` on Bob's SAE to
confirm it's the identical key - there's no need to announce key_IDs over
the mesh itself.

## Why Go, and why zero external dependencies

Everything here is standard library only. A Pi with no package proxy
access should still `go build` this from source with nothing but the Go
toolchain from `apt`.

## Project layout

```
cmd/kms/             main.go - wires everything together, embeds the dashboard
cmd/smoketest/        standalone test of the crypto + Meshtastic encode/decode
                       pipeline; run with `go run ./cmd/smoketest`
internal/config/      JSON config loading (alice + bob SAE configs)
internal/cryptoutil/  AES-256-GCM encrypt/decrypt
internal/qkdbox/         ETSI GS QKD 014 REST client (mutual TLS)
internal/keystore/    active key + rotation history
internal/auditlog/    append-only JSON-lines audit log
internal/pbwire/      minimal hand-rolled protobuf wire-format encode/decode
internal/meshtastic/  Meshtastic serial Stream API: framing, MeshPacket/Data
                       encode+decode, raw termios serial port setup
internal/api/         HTTP status/rotate/send/log endpoints + dashboard
```

## What's genuinely verified vs. what needs your confirmation

**Verified against the real Meshtastic protobuf source** (cloned from
`github.com/meshtastic/protobufs` while building this, not from memory):
- `Data` message field numbers (portnum=1, payload=2)
- `MeshPacket` field numbers (to=2, channel=3, decoded=4)
- `ToRadio`/`FromRadio` field numbers (ToRadio.packet=1, FromRadio.packet=2)
- The `0x94 0xC3 <len_msb> <len_lsb>` serial stream framing, taken from
  `meshtastic/firmware`'s `StreamAPI.cpp`
- All exercised end-to-end in `cmd/smoketest`: AES-GCM roundtrip + tamper
  detection, frame encoding, and a full encode->decode roundtrip through
  `Bridge.Send`/`Bridge.ReceiveLoop`.

**Assumptions you need to confirm against your actual deployment:**
1. **Both QKD box endpoints are network-reachable from this one Pi**,
   and auth is mutual TLS on both.
2. **PortNum 256 for ciphertext.** Reserved 256-511 "private application"
   range - change it in `internal/meshtastic/bridge.go` if needed.
3. **Serial device paths** (`/dev/ttyACM0` for Alice's Wio Tracker,
   `/dev/ttyACM1` for Bob's) - confirm with `ls /dev/ttyACM*` after
   plugging both in.

## Experimental: pushing the QKD key into the Meshtastic channel itself

By default, the KMS does its own AES-256-GCM encryption over a private
port number (256) - the Meshtastic channel's own PSK is untouched.

Set `"push_psk_to_channel": true` under either side's `meshtastic` config
to ALSO push each new QKD key directly into that Wio Tracker's channel
PSK, via Meshtastic's AdminMessage protobuf (`internal/meshadmin`). Since
ETSI 014 keys are 32 bytes, this always configures **AES256** channel
encryption - no conversion needed, the key drops straight into
`ChannelSettings.psk`.

This is more ambitious than the default path: it reconfigures the mesh's
own crypto, not just an application-layer wrapper - the "research
contribution" the original project brief pointed at. The handshake
(`want_config_id` -> `get_channel_request` -> fresh `session_passkey` ->
`set_channel`) is verified against the real Meshtastic protobufs and
exercised in `cmd/smoketest`, but **has not been tested against real Wio
Tracker hardware** - field numbers are correct, but firmware behavior on
rapid repeated channel reconfiguration (every `rotation_interval_seconds`)
is untested. Recommend a long rotation interval (30+ min) the first time
you try this on real hardware.

## Building

```bash
go build -o kms ./cmd/kms                           # local architecture
GOOS=linux GOARCH=arm64 go build -o kms ./cmd/kms   # cross-compile for the Pi
```

## Key source: live ETSI 014 or a static CSV file

Set `"qkd_source"` at the top level of `config.json`:

- `"etsi014"` (default) - polls the live QKD box endpoints in `alice`/`bob`
  as described above.
- `"csv"` - reads pre-generated keys from a single shared CSV file instead
  (useful for demos/testing without live QKD boxes, or if you're handed a
  batch of keys as a file export). Configure under `"csv"`:
  ```json
  "csv": {
    "path": "keys.example.csv",
    "encoding": "base64",
    "state_path": "keys/csv_cursor.json"
  }
  ```
  - CSV format: header row + `key_id,key` columns (column order and a few
    alternate names like `id`/`key_hex`/`key_b64` are also accepted - see
    `internal/qkdbox/csvsource.go`). `encoding` is `"base64"` (default) or
    `"hex"`; keys must decode to exactly 16 or 32 bytes.
  - **If your export tags every value with a prefix** (e.g. real-world
    exports seen so far use `enc:` before the base64), set `"value_prefix"`
    and it's stripped before decoding.
  - **skQCI-style wrapped keys**: if your CSV was produced by skQCI's
    `app.py` (columns `key_ID,key_b64`, values prefixed `enc:`), set
    `"pool_key_path"` to the path of skQCI's `keys/.pool_key` file. This
    enables the real unwrap: each value is base64-decoded to
    `nonce(12) || AES-256-GCM ciphertext+tag`, decrypted with the pool
    key (AAD-bound to the row's `key_ID`, matching `app.py`'s
    `_wrap_key`/`_unwrap_key`), yielding the original key's base64 text,
    which is base64-decoded once more to get the raw 32-byte key.
    Verified end-to-end in `cmd/smoketest` against a synthetic
    reference implementation of the exact same scheme, and separately
    confirmed against a real skQCI export (30,982 keys, all unwrapped
    correctly) during development.
  - **If the decoded bytes still aren't a usable 16/32-byte key** and you
    haven't set up `pool_key_path` yet, set `"allow_any_length": true` to
    load and test the CSV *parsing* (columns, prefix, ID lookups) without
    that check blocking you - the loaded bytes won't be a real AES key
    until unwrapping is configured; `cryptoutil.Encrypt` correctly errors
    out on anything other than a real 32-byte key.
  - With one shared file: "Alice" consumes rows sequentially (advancing
    and persisting a cursor at `state_path` so restarts don't reuse old
    keys), "Bob" looks the same key up by `key_id` in the same file -
    mirroring how `enc_keys`/`dec_keys` behave in real ETSI 014.
  - A ready-to-use example with 10 random 256-bit keys is at
    `keys.example.csv`; `config.example.csv.json` shows the full config.
    `keys.example.realformat.csv` + `config.example.csv-realformat.json`
    show the `enc:`-prefixed/wrapped-blob shape for testing the parser.
    `config.example.skqci.json` shows the full real skQCI setup
    (`pool_key_path` + real unwrap) once you have your own `.pool_key`
    and `qkd_keys.csv` in place.
  - Once the file is exhausted, rotation errors out (logged, not fatal) -
    add more rows or delete the state file to start over from the top.

## Running

1. Copy `config.example.json` to `config.json`, fill in both QKD box
   base URLs, cert paths, SAE IDs, and each Wio Tracker's serial device.
2. Place your mTLS client certs/keys and the KMS's CA cert under `certs/`.
3. `./kms -config config.json`
4. Open `http://<pi-ip>:8080` for the dashboard.

Or via Docker: `docker compose up -d`.

## Demo flow

1. Start the KMS - it does an immediate key rotation on startup (fetches
   via Alice, confirms via Bob), then every `rotation_interval_seconds`.
2. Use the dashboard's "Send test message" box, picking which Wio Tracker
   (Alice's or Bob's) sends it.
3. Trigger "Rotate key now" (or wait for the timer) and confirm messages
   keep flowing under the new key.
