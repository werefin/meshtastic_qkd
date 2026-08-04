## QKD-secured Meshtastic KMS

One Raspberry Pi holds both SAE identities, talks to both QKD box endpoints over ETSI GS QKD 014, and drives two Wio Tracker L1 Pro nodes over USB serial.

One process knows both sides' keys the moment it fetches one, `enc_keys` on Alice then `dec_keys` on Bob to confirm they match, so key_IDs never travel over the mesh.

Adds a dashboard, an audit log and live ETSI 014 on top of what `../meshtastic_qkd` does. Standard library only.

```
cmd/kms/        wires everything together, embeds the dashboard
cmd/qkdpsk/     fetch one key and print it as a channel PSK
cmd/smoketest/  crypto and protobuf checks with no hardware
internal/qkdbox/   ETSI 014 REST client and the CSV pool source
internal/api/   HTTP endpoints and dashboard
internal/       config, cryptoutil, keystore, auditlog, log, pbwire,
                meshtastic, meshadmin
```

### Running

1. Copy `config.example.json` to `config.json` and fill in the QKD box base URLs, cert paths, SAE IDs and each radio's serial device
2. Put the mTLS certs and CA under `certs/`
3. `go build -o kms ./cmd/kms && ./kms -config config.json`
4. Open `http://<pi-ip>:8080`

Cross-compile with `GOOS=linux GOARCH=arm64 go build -o kms ./cmd/kms`, or use `docker compose up -d`. Deployment is in [../pi_guide.md](../pi_guide.md).

On startup it rotates once, then every `rotation_interval_seconds`. The dashboard sends test messages and triggers rotation by hand.

### Key source

`"qkd_source"` selects where keys come from:

- `"etsi014"`: (default) polls the live endpoints under `alice` and `bob`, see `config.example.json`

`"csv"`: reads a static pool instead, for demos or exported key batches, see `config.example.pool.json`:

```json
"csv": {
  "path": "keys/qkd_keys.csv",
  "encoding": "base64",
  "value_prefix": "enc:",
  "pool_key_path": "keys/.pool_key",
  "state_path": "keys/csv_cursor.json"
}
```

The file needs a header plus `key_ID` and `key_b64` columns; keys must decode to 16 or 32 bytes. `value_prefix` is stripped before decoding.

With `pool_key_path` set each value is unwrapped: base64 decode to `nonce(12) || AES-256-GCM ciphertext+tag`, decrypt under the pool key, then base64 decode the result. Both AAD forms are accepted, bound to the row `key_ID` and unbound.

Alice consumes rows in order and persists a cursor to `state_path` so restarts never reuse a key; Bob looks the same `key_ID` up in the same file. When the pool is exhausted, rotation errors out and is logged rather than fatal.

`allow_any_length: true` skips the length check, for testing CSV parsing before unwrapping is configured. The loaded bytes are not usable keys.

### Verified against the real protobuf definitions

Field numbers were taken from `meshtastic/protobufs`, not guessed: `Data` portnum 1 and payload 2, `MeshPacket` to 2, channel 3, decoded 4, id 6,
hop_limit 9, `ToRadio` packet 1 and want_config_id 3, `FromRadio` packet 2. Serial framing `0x94 0xC3 <len msb> <len lsb>` comes from the firmware's
`StreamAPI.cpp`. `cmd/smoketest` exercises all of it plus AES-GCM roundtrip and tamper detection.

Three behaviours were found on real hardware and matter if you write your own client: `want_config_id` must be sent on connect or the firmware never streams
packets back; sending node's serial stream must be drained or it stalls; `MeshPacket.id` and `hop_limit` must be set on every packet.

### Confirm before deploying

- Both QKD box endpoints are reachable from this Pi and both use mutual TLS
- PortNum 256 for ciphertext, in the reserved private range. Change it in `internal/meshtastic/bridge.go` if it clashes
- Serial device paths. Prefer `/dev/serial/by-id/...`, since `/dev/ttyACMn` is assigned in plug order and moves when a node is power cycled

### Pushing QKD key into the channel PSK

By default the KMS does its own AES-256-GCM over port 256 and leaves the Meshtastic channel key alone.

Set `"push_psk_to_channel": true` under either side's `meshtastic` config to also push each new key into that radio's channel PSK through the AdminMessage
handshake in `internal/meshadmin`. ETSI 014 keys are 32 bytes, so this always elects AES256.

This reconfigures the mesh's own crypto rather than layering over it. The handshake is verified against the protobufs and in `cmd/smoketest`. Use a long rotation interval the first time. `../meshtastic_qkd/rotate.sh` does the same job through the Meshtastic CLI and has been proven on hardware.
