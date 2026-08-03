# Raspberry Pi — automatic QKD key rotation

Move the working setup onto a Pi so key rotation happens by itself, unattended.
The Pi holds the 24,322-key pool and pushes a fresh QKD key into both Wio
Trackers on a schedule; the radios stay dumb.

**Prerequisite:** `meshtastic_qkd/provision.sh` already passing on your
laptop. Do not start here.

---

## 1. What to install on the Pi

Raspberry Pi OS **64-bit** (Bookworm or newer), then four things:

```bash
sudo apt update && sudo apt install -y pipx

# a) Meshtastic CLI - provision.sh uses it to write channel keys
pipx install "meshtastic[cli]"
pipx ensurepath

# b) Go 1.22+ - Bookworm's apt Go is 1.19, too old for this module
GO_VER=1.24.5                                    # check https://go.dev/dl
curl -LO https://go.dev/dl/go${GO_VER}.linux-arm64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go${GO_VER}.linux-arm64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/.local/bin' >> ~/.profile
source ~/.profile

# c) serial port access
sudo usermod -aG dialout $USER      # then log out and back in

# d) verify
go version && meshtastic --version && groups | grep dialout
```

That is the whole dependency list. The Go code itself is standard-library
only — no modules to download, which matters on a Pi behind a restricted
network.

## 2. Copy the project across

```bash
# from your laptop
rsync -av --exclude state/ \
  ~/Desktop/QUTE/qkd-kms-both-versions/meshtastic_qkd/ \
  pi@<pi-ip>:/opt/qkd-mesh/
```

This includes `keys/qkd_keys.csv` and `keys/.pool_key` — the pool travels with
it. `state/` is excluded so the Pi starts its own key cursor rather than
inheriting your laptop's position.

On the Pi:

```bash
cd /opt/qkd-mesh
chmod 600 keys/*  && chmod 700 keys
go test ./...            # offline check: crypto, protobuf, pool unwrap
```

## 3. Plug in both radios and provision once

```bash
ls /dev/serial/by-id/    # expect two TRACKER_L1 entries
./provision.sh
```

Expect `READY`. Both radios are now keyed from the Pi's pool. If this fails,
fix it before setting up the service — the service just runs this on a loop.

> **USB power matters more on a Pi than on a laptop.** Use the Pi's own USB
> ports, not a bus-powered hub. Two radios plus LoRa transmit spikes at 27 dBm
> is exactly the load that caused the adapter failures during bench testing.

## 4. Run rotation as a service

```bash
sudo tee /etc/systemd/system/qkd-rotate.service >/dev/null <<EOF
[Unit]
Description=QKD key rotation for Meshtastic radios
After=network-online.target

[Service]
Type=simple
User=$USER
SupplementaryGroups=dialout
WorkingDirectory=/opt/qkd-mesh
Environment=PATH=/usr/local/go/bin:/home/$USER/.local/bin:/usr/bin:/bin
ExecStart=/opt/qkd-mesh/rotate.sh 1800
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now qkd-rotate
journalctl -u qkd-rotate -f
```

`1800` is the rotation interval in seconds. Below 300 s the script refuses:
EU_868 enforces a 10% duty cycle and each rotation costs a few packets.

## 5. Reading the logs

Every component logs in one format:

```
2026/08/03 17:30:31.193873 [INFO] MESHCHAT[13116] [SND] transmitted 55 bytes on port 256 ...
└─ timestamp ─────────────┘ └lvl┘ └── role[id] ─┘ └tag┘ └─ message ──────────────────────
```

Tags: `POOL` pool loading · `KEY` key selection · `PSK` writing a channel key ·
`CFG` handshake/config · `SND` transmit · `RCV` receive · `CRY` encrypt/decrypt ·
`ROT` rotation cycle · `OK` success · `ERR` failure.

A healthy rotation cycle:

```
2026/08/03 17:30:29.102 [INFO] ROTATOR[812]  [ROT] cycle 4 starting
2026/08/03 17:30:29.192 [INFO] MESHCHAT[901] [POOL] pool loaded: 24322 keys total, 24314 unused
2026/08/03 17:30:29.192 [INFO] MESHCHAT[901] [KEY] using key_ID 75ba39e2-... (32 bytes, AES-256)
2026/08/03 17:30:29.192 [INFO] MESHCHAT[901] [CFG] auto-detected node 1 by USB serial: 4C5A0A2C4A3FBACB
2026/08/03 17:30:31.193 [INFO] MESHCHAT[901] [CRY] encrypted 27 bytes into 55 bytes, AAD=key_ID
2026/08/03 17:30:31.193 [INFO] MESHCHAT[901] [SND] transmitted 55 bytes on port 256 via 4C5A...
2026/08/03 17:30:32.524 [INFO] RECEIVER[C253D40C7132B761] [RCV] ciphertext packet on port 256 (55 bytes)
2026/08/03 17:30:32.524 [INFO] RECEIVER[C253D40C7132B761] [CRY] decrypted 27 bytes, GCM tag verified
2026/08/03 17:30:32.524 [INFO] MESHCHAT[901] [OK] round trip complete under QKD key_ID 75ba39e2-...
2026/08/03 17:30:33.001 [INFO] ROTATOR[812]  [OK] cycle 4 complete in 4s, radios now keyed with 75ba39e2-...
```

The gap between `[SND]` and `[RCV]` is the real over-the-air latency — about
1.3 s on LONG_FAST.

A failed cycle logs `[ERROR] ... [ERR] cycle N failed` and **keeps the radios
on their previous key**. Rotation failure degrades to "no rotation", never to
"broken link".

Useful checks:

```bash
journalctl -u qkd-rotate -f | grep -E '\[OK\]|\[ERR\]'   # cycle outcomes only
./provision.sh --verify                                  # what the radios hold now
cat state/pool_cursor.json                               # how much pool is consumed
```

## 6. Pool budget

24,322 keys, one per rotation:

| Interval | Pool lasts |
|---|---|
| 30 min | ~1.4 years |
| 1 hour | ~2.8 years |
| 5 min | ~85 days |

When exhausted, rotation errors out (logged, not fatal) and the radios keep
their last key. Refill by copying a newer `qkd_keys.csv` from skQCI and
deleting `state/pool_cursor.json`.

---

## Optional: the full KMS instead

`kms_rpi/` is the larger program — web dashboard, JSON-lines audit
log, and live **ETSI GS QKD 014** retrieval from QKD box endpoints over mutual
TLS rather than a CSV snapshot. Steps 1-3 above cover its prerequisites too;
see `kms_rpi/README.md` for its own configuration.

Two things to know before you do:

- It now carries the three fixes found during bench testing — the
  `want_config_id` handshake at startup, and `MeshPacket.id` / `hop_limit` on
  every packet. Without those it transmits but never receives.
- Its `push_psk_to_channel` option writes the QKD key into the channel using
  Meshtastic's AdminMessage protobuf directly, rather than shelling out to the
  CLI. That path is verified against the protobuf definitions and in
  `cmd/smoketest`, but **has not been run against real Wio Tracker hardware**.
  `rotate.sh` uses the CLI path, which has. Try the KMS route with a long
  interval first, and keep `rotate.sh` as the fallback.

Point the KMS at the same pool with `config.example.skqci.json`.
