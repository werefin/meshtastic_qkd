## Meshtastic QKD

Fresh keys from two QKD boxes go straight into two LoRa radios every 2 minutes by default. Everything on the radio channel is encrypted under a key that came out of the QKD link minutes ago.

### Setup per building

Each building has a QKD box, linked to the other building's box by the QKD fiber. A Raspberry Pi Zero 2 W or 3 B+ is connected to the box's keys port, runs `qkdkms` and `qkdradio`, and talks to the box over ETSI GS QKD 014 or SKIP, with mutual TLS 1.3. A Meshtastic radio hangs on the Pi's USB, and the two radios talk over LoRa 868 MHz.

The two Pis share no network: they agree on each key over the radio itself. The key goes into the radio's RAM, so there is no reboot and no flash write, and the key is gone at power-off. The radios keep stock Meshtastic firmware; nothing is installed on them.

### Without a QKD box

`padkms` stands in for the boxes with a one-time pad: true random keys from a Pi's hardware noise generator, carried by USB stick to both Pis and served to `qkdkms` over ETSI 014 on localhost, every key used once and then wiped. A 1 GiB pad lasts about 64 years at one rotation every 2 minutes. See [deploy.md](deploy.md#without-a-qkd-box-one-time-pad).

### Web interface

One command per Pi, then everything else happens in a browser: setup, certificates, the rotation interval, the service, the radio, the check, the log and messages to the other Pi.

```bash
sudo ./qkdkms ui                        # installs it, prints its address and a one-time code
```

The Pi opens its own Wi-Fi, with no internet behind it, so the page works with every network down: join it from a laptop or phone, open `https://10.42.0.1`, type the one-time code. Each code signs in once within 15 minutes, `sudo qkdkms ui -code` prints another; there is no password. The page is served over TLS 1.3 by a sandboxed, unprivileged process; a root helper does the privileged work from a fixed list of requests. No page shows a key, a key_ID or a check value.

Messages from the page go either to the other Pi only, under the second QKD key, or on the channel, where phones paired to the radios with the Meshtastic app read them and answer; their channel messages show on the page too.

### Two keys per rotation

| key | held by | protects |
|---|---|---|
| channel key | both radios, RAM only | every packet on the channel, AES-256 |
| application key | both Pis, memory only | `qkdkms send` / `listen` messages, AES-256-GCM, inside the channel encryption |

### How the two Pis agree on a key

| message | from | what happens |
|---|---|---|
| `enc_keys` | Pi A (master) to its box | the box hands out two fresh keys and their key_IDs |
| PROPOSE | Pi A to Pi B | carries the two key_IDs, tagged with the keys |
| `dec_keys` | Pi B to its box | the box hands out the same two keys; Pi B checks the tag |
| ACCEPT | Pi B to Pi A | tagged with the keys: Pi B holds them too |
| SWITCH | Pi A to Pi B | both radios change key at the same moment |
| SWITCHED | Pi B to Pi A | sent under the new key: the radio link works with it |
| ACTIVE | Pi A to Pi B | sent under the new key, the same proof the other way |

Only key_IDs travel, never keys. From the second rotation on, PROPOSE travels encrypted under the current key.

### Repository

| folder | note |
|---|---|
| `meshtastic/` | `qkdradio`: talks to the radio over USB, writes keys into its RAM, rewrites them after a radio reboot |
| `kms/` | `qkdkms`: keys from the QKD box, agreement with the other Pi, certificates, setup, web interface; `padkms`: one-time pad keys when no QKD box is at hand; `mockkms`: a simulated pair of QKD boxes for testing |
| `internal/` | shared by both |

### Commands

```bash
./build.sh                              # binaries for the Pi in dist/arm64
sudo ./qkdkms ui                        # web interface, the rest from the browser
sudo ./qkdkms setup ...                 # or the command line, see deploy.md
sudo qkdkms check                       # is everything working
sudo qkdkms status                      # current key, last rotation, the other Pi
sudo qkdkms interval 5m                 # rotate every 5 minutes instead of 2, same on both Pis
sudo qkdkms send "hello"                # application message to the other Pi
sudo qkdkms listen                      # messages from the other Pi
sudo padkms status                      # one-time pad: keys left, years left
go test -race ./...
go run ./kms/internal/webui/preview     # web interface against a simulated Pi, https://localhost:8443
```

Hardware, setup, testing without a box and troubleshooting are in [deploy.md](deploy.md). What is protected, how, and the limits are in [security.md](security.md).

### License

MIT, see [LICENSE](LICENSE).
