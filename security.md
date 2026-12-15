## Security

### Where the keys go

| where | how it is protected |
|---|---|
| QKD box to `qkdkms` | mutual TLS 1.3 only, ETSI 014 or SKIP, on the box's key port; post-quantum hybrid key exchange (X25519MLKEM768) whenever the box supports it |
| `qkdkms` memory | locked: no swap, no core dump, no ptrace from other processes; the application key stays here |
| `qkdkms` to `qkdradio` | a private pipe between the two processes |
| `qkdradio` to the radio | USB |
| radio | RAM only, never flash |
| air | AES-256 under the channel key |

Keys never touch a disk, a log, argv or the environment, and old keys are wiped when replaced. Only key_IDs and HMAC tags cross between the buildings, never keys.

### Two layers

| layer | key | held by | protects |
|---|---|---|---|
| channel | QKD key 1 | both radios, RAM only | every packet on the channel, phone messages included |
| application | QKD key 2 | both Pis, memory only | `qkdkms send` messages, with per-message integrity |

An application message is encrypted twice, under two independent QKD keys.

### Threats

| an attacker who | gets | because |
|---|---|---|
| listens to the radio | ciphertext only | channel key is a QKD key |
| reads the coordination messages | key_IDs | key_IDs are public in ETSI 014 and SKIP, and useless without the other box's certificate; from the second rotation on, the next key_ID travels encrypted under the current key |
| forges or alters a message | nothing | every message carries an HMAC under the new keys |
| replays a message | nothing | the box hands each key out once, used key_IDs and nonces are remembered |
| tampers with an application message | nothing | AES-GCM authentication fails, the message is dropped |
| pairs a phone with no PIN | nothing | radios with no-PIN Bluetooth are refused |
| uses the radio's remote admin channel | nothing | radios with the legacy admin channel on are refused |
| bridges the channel to MQTT | nothing | uplink and downlink are forced off on the QKD channel |
| takes the radio | nothing after power-off | key only in RAM |
| reaches the Pi through the key port | nothing | firewall: the key port talks to the box only |
| compromises the service | the radio's USB port and the box's API | systemd sandbox: no capabilities, read-only system, network limited to the box |
| records the key port cable to decrypt it later | nothing, when the box supports post-quantum TLS | the session prefers X25519MLKEM768; `kms.require_pq_tls` refuses anything else |
| floods forged HELLOs to drain the box | at most one rotation a minute | HELLO-driven rotations are rate limited, failed proposals slow down further attempts |
| stops the rotation | a radio link that goes quiet | after `max_key_age` both radios park on random keys |

### Limits

AES-256 keyed by QKD is quantum-resistant, not information-theoretically secure.

Channel encryption in Meshtastic is AES-CTR, with no per-packet integrity; the application layer adds it for `send` and `listen`. Meshtastic direct messages use X25519, not the QKD key, so use channel messages. A paired phone receives the current channel key.

The radio enforces nothing on its own: if the Pi dies, the radio keeps the last key until it reboots. Without `pairing_secret` the control channel key is derived from the SAE IDs and is not secret; it only carries the first key_ID.

If the box offers only classical TLS, the keys reach the Pi under ECDHE alone; `qkdkms check` shows which key exchange the session used.

Certificate checks use the Pi's clock, so keep it right; an RTC module helps offline. No QKD link means no radio link, by design.

The no-reboot write comes from the firmware source and a simulation of it; each real write is confirmed in the log.

### Memory safety

Go rules out buffer overflows and use-after-free; what is left is data races and leaks, and both are tested. Every test runs under the race detector; key material is reachable only through locked methods, and each component owns its key buffers, so a wipe in one place cannot zero a key another place is still writing. Leak tests check that the agent and the two nodes leave no goroutine behind after work and shutdown. Every parser of outside input, serial frames, radio messages, over-the-air coordination, application messages and the box's answers, is fuzzed in CI.

### Check it

```bash
go test -race ./...
sudo qkdkms check
journalctl -u qkdkms | grep -E 'OK|ERR|REFUSING|parked'
```
