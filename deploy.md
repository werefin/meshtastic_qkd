## Deploy

| part | note |
|---|---|
| Raspberry Pi Zero 2 W, or Raspberry Pi 3 B+ | Raspberry Pi OS Lite 64-bit |
| USB OTG hub with Ethernet, or an Ethernet HAT | Zero has one USB port, and it needs both the radio and the cable to the box |
| Seeed Wio Tracker L1 Pro, or any Meshtastic radio | stock firmware |
| QKD box's keys port | plus that SAE's certificate bundle from the box |

The cable from the box's keys port goes into the hub's Ethernet port, the radio into one of its USB ports, the hub into the Pi.

### Tested hardware

| hardware | note |
|---|---|
| Raspberry Pi 3 B+ | Ethernet and four USB ports built in, no hub needed |
| Raspberry Pi Zero 2 W | through a USB OTG hub with Ethernet |
| Seeed Wio Tracker L1 Pro | stock Meshtastic firmware 2.7.26 |

### Prepare the two radios, once

On a laptop with the Meshtastic CLI, each radio in turn:

```bash
meshtastic --set lora.region EU_868 --set lora.modem_preset LONG_FAST
meshtastic --ch-index 0 --ch-set name qkd
meshtastic --set bluetooth.mode RANDOM_PIN        # or: --set bluetooth.enabled false
```

Same region, preset and channel name on both radios.

### Build, on the laptop

```bash
./build.sh            # dist/arm64: qkdkms, qkdradio, padkms, mockkms, SHA256SUMS
./build.sh amd64      # mockkms for the laptop
```

Static binaries. The Pi needs no Go, no Python, no Docker.

### Test without a box

`mockkms` simulates two QKD boxes speaking ETSI 014 and SKIP over mutual TLS.

```bash
./dist/amd64/mockkms -hosts 192.168.1.50      # the laptop's address as the Pis see it
```

It prints the setup line for each Pi. Copy `mockkms-pki/sae-a/` to Pi A and `mockkms-pki/sae-b/` to Pi B. Then:

```bash
curl -X POST 127.0.0.1:8080/eve         # eavesdropper on the fiber: no more keys, radios go quiet
curl -X POST 127.0.0.1:8080/link/up     # fiber back: radios re-key by themselves
curl 127.0.0.1:8080/status
```

### Without a QKD box: one-time pad

`padkms` stands in for the two boxes when no QKD link is at hand. One Pi turns its hardware noise generator into a pad of true random keys, once; a USB stick carries the same pad to both Pis; each Pi serves its copy to `qkdkms` over ETSI GS QKD 014 on localhost, with mutual TLS 1.3. The master's `enc_keys` takes the next unused keys, the slave's `dec_keys` takes exactly the keys the master named, and every key is wiped from the pad once used. The keys never cross a network, so their secrecy is information-theoretic, as with a one-time pad, as long as the stick never leaves your hands.

Raw bytes from `/dev/hwrng` pass the NIST SP 800-90B repetition count and adaptive proportion tests, 64 of them are condensed into each 256-bit key with SHA3-256, and the result is mixed with the kernel's generator, so each key is at least as random as the better of the two sources. A rotation uses two keys, one for the radio and one for messages:

| pad | keys | at one rotation every 2 minutes | every 10 minutes |
|---|---|---|---|
| `-size 256M` | 8 million | about 16 years | about 80 years |
| `-size 1G`, the default | 33 million | about 64 years | about 319 years |

On the Pi that makes the pad, with a USB stick in it (Raspberry Pi OS Lite does not mount sticks by itself):

```bash
lsblk                                           # the stick, e.g. sda1
sudo mount /dev/sda1 /mnt
sudo ./padkms gen -master sae-1 -slave sae-2 -out /mnt/pad.qkdpad
sudo umount /mnt
```

How long it takes depends on the Pi's noise generator; `gen` shows its speed and the time left. Then on each Pi, with the stick:

```bash
sudo mount /dev/sda1 /mnt
sudo ./padkms setup -pad /mnt/pad.qkdpad -sae sae-1      # sae-2 on the other Pi
sudo umount /mnt
```

`setup` copies the pad into `/var/lib/padkms`, makes local certificates (EC P-256, the CA key is never stored), installs a sandboxed service that listens on 127.0.0.1:8014 only, and prints the line that points `qkdkms` at it:

```bash
sudo ./qkdkms setup -role master -kms https://127.0.0.1:8014/api/v1/keys -local-sae sae-1 -remote-sae sae-2 \
  -certs /etc/padkms/client.crt,/etc/padkms/client.key,/etc/padkms/ca.crt -require-pq
```

`sudo padkms status` shows the keys left. Loading the same pad again never brings back a key this Pi already used. Once both Pis have the pad, lock the stick away or destroy it: flash memory keeps copies after deleting, on the stick and on the SD cards alike. To go back to a QKD box, run `qkdkms setup` again with its `-kms` and `-certs`.

### Set up each Pi from the browser

Copy `qkdkms`, `qkdradio` and `SHA256SUMS` to the Pi, then one command:

```bash
sha256sum --ignore-missing -c SHA256SUMS
sudo ./qkdkms ui
```

It installs both binaries and the web interface, turns the Pi's Wi-Fi into its own network with no internet behind it, and prints that network's name and password, the SHA-256 of the certificate the Pi made for the page, and a one-time code. Ten seconds later the Wi-Fi switches over, so an SSH session over the building Wi-Fi still sees all of it. Join the Pi's network from a laptop or phone and open `https://10.42.0.1`; the browser warns once about the certificate, compare its SHA-256 with the one printed. Type the code, open Setup, fill in the role, the box address, the two SAE IDs, the certificate bundle and the keys port, and apply. The page then shows the rotation live; certificates, the interval, the service, the radio, the check, the log and messages to the other Pi are all on it.

| command | when |
|---|---|
| `sudo qkdkms ui -code` | a new one-time code: one sign-in within 15 minutes, there is no password |
| `sudo qkdkms ui -port 8443` | another HTTPS port than 443 |
| `sudo qkdkms ui -new-wifi-password` | a new password for the Pi's own Wi-Fi |
| `sudo qkdkms ui -no-hotspot` | keep the Pi's Wi-Fi as it is, the page is then reached over the building network |
| `sudo qkdkms ui -remove` | remove the web interface and the Pi's own Wi-Fi, the building Wi-Fi connects again, the QKD service stays |
| `go run ./kms/internal/webui/preview` | on the laptop: the web interface against a simulated Pi, `https://localhost:8443` |

The Pi's own Wi-Fi uses WPA2 with AES and forwards nothing: its clients reach the page and nothing behind the Pi. The interface listens only to private networks, never through the keys port, and has its own unprivileged user that cannot read the config, the certificates or the keys. Every privileged action goes through a root helper that systemd starts per request on a socket only that user can open; [security.md](security.md) has the details.

### Set up each Pi from the command line

The same without a browser. Copy `qkdkms`, `qkdradio`, `SHA256SUMS` and the certificate bundle to the Pi:

```bash
sha256sum --ignore-missing -c SHA256SUMS

# building A
sudo ./qkdkms setup -role master -kms https://192.168.10.1/api/v1/keys -local-sae SAE_A -remote-sae SAE_B -certs sae_a.p12 -keysport eth0 -ip 192.168.10.20/24

# building B
sudo ./qkdkms setup -role slave -kms https://192.168.20.1/api/v1/keys -local-sae SAE_B -remote-sae SAE_A -certs sae_b.p12 -keysport eth0 -ip 192.168.20.20/24
```

Setup installs both binaries, the config, the certificates, a firewall on the keys port and the service. Then plug in the radio and the keys port cable. The service starts at boot.

`-certs` takes a `.p12` bundle or PEM files (`client.crt,client.key,ca.crt`). If the bundle has no CA, add `-trust-kms` while the Pi is on the keys port: it shows the box's certificate fingerprint before trusting it. To make the private key on the Pi instead, run `sudo qkdkms certs request` (EC P-256, never RSA), have the box sign the CSR, then pass `-certs signed.crt,ca.crt`. Run setup again to change anything: it keeps the config and changes only what the flags given say.

### Bench: one Pi, one box, two radios

To test with a single QKD box, one Pi drives both radios: every key from the box goes into both at the same moment, with no reboot, and the two radios talk to each other over LoRa under it. There is no second Pi to agree with, so this tests the box, the radios and the rotation, not the agreement between Pis. Plug both radios into the Pi and name them by path:

```bash
./qkdradio list
sudo ./qkdkms setup -role bench -kms https://192.168.10.1/api/v1/keys -local-sae SAE_A -remote-sae SAE_B \
  -certs bundle.pem -keysport eth0 -ip 192.168.10.20/24 \
  -device /dev/serial/by-id/<first radio> -device2 /dev/serial/by-id/<second radio>
```

In the web interface, choose Bench in Setup and pick both radios. Messages sent from the page leave through the first radio and come back through the second.

### Check and run

```bash
sudo qkdkms check           # OK / WARN / FAIL for certificates, box, radio, host
sudo qkdkms status
journalctl -u qkdkms -f
sudo qkdkms send "hello"    # on one Pi
sudo qkdkms listen          # on the other
```

After each rotation the log shows that the radio did not reboot:

```
[INFO] RADIO[4C5A0A2C4A3FBACB] [OK] key_ID 4ce667fd-...: no reboot, still held 15s after the write, RAM only, flash untouched
```

Stop the service before using the Meshtastic CLI on the radio: `sudo systemctl stop qkdkms`.

### Rotation interval

By default a fresh key goes into the radios every 2 minutes. Choose another interval at setup with `-interval 5m`, in the web interface under Service and radio, or later on both Pis with:

```bash
sudo qkdkms interval        # every 2m0s, radios parked after 6m0s without a rotation
sudo qkdkms interval 5m     # rewrites the config, keeps the old one as config.json.bak, restarts the service
```

Give both Pis the same interval. Each parks its radio on a random key after three of its own intervals without a rotation, so a slave set much shorter than its master goes dark between rotations. 2 minutes is the shortest allowed over the radio, where a rotation costs a few seconds of airtime and EU 868 MHz allows 10%; with `peer` the minimum is 30 seconds.

### Config

`/etc/qkdkms/config.json`, written by setup:

| field | default | |
|---|---|---|
| `role` | | `master`, `slave`, or `bench`: one Pi, one box, two radios |
| `interval` | `2m` | minimum 2m, or 30s with `peer` |
| `kms.protocol` | `etsi014` | `skip` for a box that delivers keys over SKIP; setup takes `-protocol skip` |
| `kms.url`, `kms.local_sae_id`, `kms.remote_sae_id` | | the box (ETSI 014 base URL, or the SKIP address `https://<box>`) and the two IDs (SAE IDs, or SKIP system IDs) |
| `kms.require_pq_tls` | `false` | refuse a session with the box that lacks the post-quantum key exchange |
| `radio.device2` | | `bench` only: the second radio |
| `radio.channel` | `0` | slot carrying the QKD key |
| `radio.control_channel` | `1` | slot the Pis coordinate on |
| `radio.hop_limit` | `0` | `0` when the two radios hear each other directly; `1` to `3` only with relays between the buildings |
| `radio.storage` | `ram` | `flash` also saves each key to flash, not recommended |
| `app_layer` | `true` | second key per rotation for `send` / `listen` |
| `max_key_age` | 3 x interval | no rotation for this long: radios parked on random keys |
| `pairing_secret` | | hex, same on both Pis, hides the control channel too |
| `peer` | | other Pi's UDP host:port, only if the two networks route to each other |

### Troubleshooting

| problem | fix |
|---|---|
| QKD box FAIL, timeout | keys port cable, `-ip` subnet, box URL |
| `certificate signed by unknown authority` | `sudo qkdkms certs trust-kms` |
| `protocol version not supported` | the box offers TLS 1.2 at most; this system requires TLS 1.3, enable it on the box |
| SKIP box asks for a pre-shared key | TLS with a pre-shared key is not supported; configure the box for certificates over TLS 1.3, as the SKIP draft allows |
| `KMS answered 401` | certificate CN is not the SAE the box expects |
| `KMS answered 503` | box has no keys, QKD link down |
| radio not reachable | USB cable, hub power, `qkdradio list` |
| `pad exhausted` | make a new pad with `padkms gen` and load it on both Pis |
| `key not found` from `padkms` | the two Pis hold different pads, or the key was already used |
| `operation not permitted` opening the radio | its USB driver loaded after the service started: `sudo systemctl restart qkdkms`; setup makes it load at every boot |
| `REFUSING to key this radio` | the line names the setting and the CLI command that fixes it |
| `no key confirmation after 4 proposals` | other Pi down, out of range, different region, preset or channel name |
| `fails key confirmation` | the boxes gave different keys, or a forged message; nothing was switched |

### Releases and updates

| workflow | runs | does |
|---|---|---|
| `ci` | every push to main, every pull request, weekly | format, vet, staticcheck, govulncheck, race tests, builds every architecture, fuzzes every parser for a minute |
| `release` | only when you start it, from `main` | tests, builds arm64, armv6 and amd64, tags the commit, publishes the archives with `SHA256SUMS` and signed build provenance |
| `go-update` | weekly | when a newer stable Go exists, bumps `go.mod`, runs the race tests and opens a pull request |
| Dependabot | weekly | pull requests for newer GitHub Actions and Go modules |

Once everything is tested, release from the Actions tab (release, Run workflow, enter the version), or:

```bash
gh workflow run release -f version=v1.0.0
```

On the Pi, check a downloaded archive before unpacking it:

```bash
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify meshtastic_qkd_v1.0.0_linux_arm64.tar.gz --repo werefin/meshtastic_qkd
```

For `go-update` to open pull requests, enable "Allow GitHub Actions to create and approve pull requests" under Settings, Actions, General.

