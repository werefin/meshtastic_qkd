## Raspberry Pi key rotation

The Pi holds the key pool and pushes a fresh QKD key into both radios on a schedule. The radios stay dumb. Get `meshtastic/provision.sh` passing on a laptop first.

### Blank Pi 3

Flash the card with Raspberry Pi Imager.

* Device: Raspberry Pi 3
* OS: Raspberry Pi OS Lite (64 bit)
* Storage: microSD card

Pick the 64 bit image. The Pi 3 CPU is 64 bit capable and the Go tarball in the next section is arm64. The 32 bit image needs a different tarball, see the note at the end of this section.

Open the gear icon before writing and set:

* hostname, for example `qkdpi`
* enable SSH with password authentication
* username and password
* wifi SSID, password and country, unless you use Ethernet
* locale and timezone

Write the card, put it in the Pi, power on, wait about a minute, then:

```bash
ssh <user>@qkdpi.local
sudo apt update && sudo apt full-upgrade -y
sudo reboot
```

If `qkdpi.local` does not resolve, look for it on the network:

```bash
ping -c1 qkdpi.local

for i in $(seq 1 254); do (ping -c1 -W1 192.168.1.$i >/dev/null 2>&1 &); done; sleep 5
ip neigh | grep -iE "b8:27:eb|dc:a6:32|e4:5f:01|28:cd:c1|d8:3a:dd|2c:cf:67"
```

The second block matches Raspberry Pi's own MAC prefixes against the LAN's ARP table, so it finds the Pi even if mDNS is not working. Adjust `192.168.1` to
your own subnet if different, check with `ip route`. If neither finds it, check your router's admin page for a DHCP client named `qkdpi` or `raspberrypi`, that often sees a device before `ping`/`arp` does.

```bash
vcgencmd get_throttled     # 0x0 means fine, anything else means undervoltage
dmesg | grep -i voltage
```

A powered USB hub solves it if the supply is marginal. The Pi 3 has 1 GB of RAM and a slow card reader, so the first `go build` and `go test` take a few minutes. That is normal, the project itself is small.

On the 32 bit image, replace the tarball in the next section with `go${GO_VER}.linux-armv6l.tar.gz`. Everything else is identical.

### Install

Raspberry Pi OS 64 bit.

```bash
sudo apt update && sudo apt install -y pipx
pipx install "meshtastic[cli]" && pipx ensurepath

GO_VER=1.24.5
curl -LO https://go.dev/dl/go${GO_VER}.linux-arm64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go${GO_VER}.linux-arm64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/.local/bin' >> ~/.profile
source ~/.profile

sudo usermod -aG dialout $USER    # log out and back in
```

Bookworm ships Go 1.19, too old. The project itself is standard library only, so nothing else is fetched at build time.

### Deploy

```bash
rsync -av --exclude state/ meshtastic/ pi@<ip>:/opt/qkd-mesh/

cd /opt/qkd-mesh && chmod 700 keys && chmod 600 keys/*
go test ./...
./provision.sh
```

The pool travels with the copy. `state/` is excluded so the Pi keeps its own cursor. Fix any failure here before the next step, the service just runs this in a loop.

Use the Pi USB ports, not a bus powered hub. Two radios plus transmit spikes at 27 dBm is what causes brownouts.

### Service

```bash
sudo tee /etc/systemd/system/qkd-rotate.service >/dev/null <<EOF
[Unit]
Description=QKD key rotation service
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

sudo systemctl daemon-reload && sudo systemctl enable --now qkd-rotate
journalctl -u qkd-rotate -f
```

1800 is the interval in seconds. A failed cycle logs ERR and leaves the radios on their previous key, so rotation failure degrades to no rotation, never to a broken link.

### Logs

```
2026/08/03 17:30:31.193873 [INFO] MESHCHAT[13116] [SND] transmitted 55 bytes on port 256
```

Tags: POOL, KEY, PSK, CFG, SND, RCV, CRY, ROT, OK, ERR.

```
[INFO] ROTATOR[812]  [ROT] cycle 4 starting
[INFO] MESHCHAT[901] [POOL] pool loaded: 24322 keys total, 24314 unused
[INFO] MESHCHAT[901] [KEY] using key_ID 75ba39e2 (32 bytes, AES-256)
[INFO] MESHCHAT[901] [SND] transmitted 55 bytes on port 256
[INFO] RECEIVER[C253D40C7132B761] [RCV] ciphertext packet on port 256 (55 bytes)
[INFO] RECEIVER[C253D40C7132B761] [CRY] decrypted 27 bytes, GCM tag verified
[INFO] ROTATOR[812]  [OK] cycle 4 complete in 4s
```

The gap between SND and RCV is the real over the air latency, about 1.3 s on LONG_FAST.

```bash
journalctl -u qkd-rotate -f | grep -E '\[OK\]|\[ERR\]'
./provision.sh --verify       # what the radios hold now
cat state/pool_cursor.json    # how much pool is consumed
```

### Raspberry Pi KMS

`kms/` adds a dashboard, an audit log, and live ETSI GS QKD 014 retrieval over mutual TLS instead of a CSV snapshot. The install steps above cover its prerequisites, see `kms/README.md` for configuration. It carries the same protocol fixes, but its `push_psk_to_channel` option writes keys through Meshtastic AdminMessage rather than the CLI, and that path has never run against real hardware. `rotate.sh` uses the CLI path, which has.
