# QKD-Keyed Meshtastic — Starter

Everything needed to take a **real QKD key from your skQCI pool** and use it
to secure communication between two Seeed Wio Tracker L1 Pro nodes. Go only,
standard library only, no external dependencies.

This is the starting point: get this working and demonstrated first. The full
KMS (`../kms_rpi`) adds automatic key rotation on
top of exactly this foundation.

```
cmd/qkdkey/       take one key from the skQCI pool, print it as a Meshtastic PSK
cmd/meshchat/     encrypt -> send over LoRa -> receive -> decrypt, and prove it
internal/qkdpool/ read + unwrap skQCI's keys/qkd_keys.csv using keys/.pool_key
internal/aesgcm/  AES-256-GCM message encryption
internal/mesh/    Meshtastic serial: framing, protobuf, the client handshake
```

## One command

```bash
./provision.sh
```

Takes a fresh key from the pool, writes it into both radios, verifies they
agree, sends a test message over the air, and tells you when they are ready to
unplug. `./provision.sh <key_ID>` re-uses a specific key without consuming a
new one; `./provision.sh --verify` just reports what the radios currently hold.

After it succeeds the radios need no computer at all — see *Autonomous
operation* below.

## What the radios can and cannot store

**You cannot load the whole key pool onto the devices.** This matters for
planning, so it is worth being precise:

| | |
|---|---|
| Keys in your pool | 24,322 |
| Keys a Meshtastic node can hold | **8 max** — one PSK per channel slot |
| Realistically used | **1** — channel 0 |

Stock Meshtastic firmware has no concept of a key pool. Each of its 8 channel
slots stores exactly one PSK, and there is no mechanism in the firmware to
iterate through a set of keys, or to change key on a schedule by itself. A
node cannot rotate its own key, because nothing on the device knows what the
next key should be.

So "autonomous" splits into two different things, and only one of them is a
device capability:

| | Works unplugged? |
|---|---|
| **Communicating** under a QKD key | **Yes — already working now** |
| **Rotating** to the next QKD key by itself | **No** — needs a host |

Automatic rotation is exactly what the KMS in `../kms_rpi` provides:
a Raspberry Pi holds the pool, and on each interval pushes the next QKD key
into both radios over USB. The radios stay dumb; the Pi supplies the
intelligence. That is Phase 2, and it is the reason the Pi exists at all.

If you want more than one key resident on a node without a host, the ceiling
is 8 — one per channel — and switching between them still has to be commanded
by something. It buys little, so this starter provisions channel 0 only.

## Autonomous operation — unplug and go

Once `./provision.sh` reports READY, the key is in each radio's flash. It
survives power-off. From that point:

- **No computer is needed.** Power them from USB or battery.
- **Ordinary messaging works normally** — the Meshtastic phone app over
  Bluetooth, the device screen, `--sendtext`, the built-in canned messages.
  Everything on channel `qkd` is AES-256 encrypted under your QKD key,
  because that key *is* the channel PSK.
- **Anyone without that key hears nothing** — they see LoRa energy on the
  same frequency and cannot decrypt a byte of it.

To use the phone app: pair over Bluetooth (default PIN `123456`), and it
picks up the `qkd` channel from the node. Messages you type there are QKD-
encrypted end to end across the mesh.

The key stays in place until you re-run `./provision.sh`, which is how you
rotate manually. Re-run it on both radios whenever you want a fresh key.

## Quick start — the same thing, step by step

With both nodes plugged in, this is the whole procedure. Nothing to copy and
paste by hand: `-env` emits the key, its ID and both node paths as shell
variables, so the key never reaches your clipboard or your shell history.

```bash
cd ~/Desktop/QUTE/qkd-kms-both-versions/meshtastic_qkd

# 1. Take a fresh key from the QKD pool
eval $(go run ./cmd/qkdkey -env)
echo "using key_ID $QKD_KEY_ID"          # note this down - it is your provenance record

# 2. Load it as the channel PSK on both radios
meshtastic --port $QKD_NODE1 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd

# 3. Prove a message crosses the link under that key
go run ./cmd/meshchat -key-id $QKD_KEY_ID
```

Expected output from step 3:

```
  received    "QKD-secured hello over LoRa"

RESULT: PASS - the message crossed the LoRa link and decrypted under QKD key_ID ...
```

Between the two commands in step 2 the nodes hold different keys and cannot
talk — that is expected, not a fault. Add `-debug` to step 3 to see every
frame both nodes exchange.

**Only one program may hold a radio's USB port at a time.** Close any
Meshtastic CLI, web client or serial monitor before step 3.

### Seeing messages on the device screens

Nothing from `meshchat` appears on the Wio Trackers' displays, and that is
correct behaviour rather than a fault. It sends on **PortNum 256**
(`PRIVATE_APP`), and the firmware has no user interface for private ports — it
simply hands the bytes to the connected client. The payload is our own
AES-GCM ciphertext too, so a screen that did render it would show binary.

For a demonstration an audience can watch, send an ordinary Meshtastic text
message instead. It is still QKD-protected, because the channel PSK you loaded
in step 2 **is** the QKD key — every packet on this channel, text messages
included, is encrypted with it:

```bash
meshtastic --port $QKD_NODE1 --sendtext "Hello over a QKD-keyed link"
```

It appears on the other node's screen, in its notifications, and in the
Meshtastic phone app. Watch it arrive from the other side with:

```bash
meshtastic --port $QKD_NODE2 --listen
```

The two paths protect different things, and both are keyed by QKD:

| | `meshchat` (port 256) | `--sendtext` (port 1) |
|---|---|---|
| Visible on the screen | no — private port, no UI | **yes** |
| Channel encryption (QKD PSK) | yes | yes |
| Extra application-layer AES-256-GCM | yes | no |
| What the firmware itself can read | ciphertext only | the message text |

`meshchat`'s second layer is what carries over to the KMS: it survives a
channel-key change and is bound to a specific `key_ID`, which is what makes
per-message key rotation meaningful.

### Demonstrating that the key is what protects the link

Run this *after* the quick start passes — it deliberately breaks the link, so
it only means something once you have seen it work:

```bash
# Break it: give node 2 a different key
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk random
go run ./cmd/meshchat -key-id $QKD_KEY_ID          # expect RESULT: TIMEOUT

# Restore the QKD key
meshtastic --port $QKD_NODE2 --ch-index 0 --ch-set psk "base64:$QKD_KEY_B64" --ch-set name qkd
go run ./cmd/meshchat -key-id $QKD_KEY_ID          # expect RESULT: PASS
```

Works → breaks when the key changes → works again when the QKD key returns.
Both nodes stay in range, on the same frequency and preset the whole time; the
only variable is the key.

## Your key source

Verified against your actual pool at `~/Desktop/QUTE/skQCI/keys/`:

| | |
|---|---|
| Pool | `qkd_keys.csv` — **24,322 keys**, columns `key_ID,key_b64` |
| Wrapping | each value `enc:` + base64(nonce ‖ AES-256-GCM ciphertext) |
| Wrapping key | `.pool_key` — 32 bytes, base64 text |
| Key size | 32 bytes → **AES-256**, exactly what a Meshtastic PSK wants |
| Protocol | BBM92 (entanglement-based QKD) |

These files are read-only to this program. The only thing it writes is its own
cursor at `state/pool_cursor.json`, tracking which key is next so one is never
handed out twice.

**Two findings from checking your pool, both worth knowing:**

1. **Your pool is wrapped without AAD binding.** Current skQCI `_wrap_key`
   binds each row to its `key_ID` as AES-GCM additional authenticated data;
   your file decrypts only with an empty AAD, so it predates that change. It
   is handled (`internal/qkdpool/pool.go` tries both), but it means a
   ciphertext could be moved to a different row in the CSV without the
   decryption failing. Re-wrapping the pool with the current code would close
   that. Not urgent — it is at-rest storage on your own machine — but it is a
   real difference from what `app.py` writes today.

2. **Do not run skQCI's `app.py` key-consuming endpoints against this pool
   while using it here.** Its `_pop_key` *removes row 0 and rewrites the file*
   (archiving the key to `qkd_keys_archive.csv`). Our cursor is a row index,
   so if the file shrinks underneath us the index silently points at a
   different key. Use one or the other at a time, or give this tool a snapshot
   copy via `-csv`.

## Step 0 — This machine

Already done on this host:

- ✅ **Meshtastic CLI 2.7.11** installed via `pipx` (`~/.local/bin/meshtastic`).
  If the command isn't found, add it to your PATH:
  `export PATH="$PATH:$HOME/.local/bin"` (put it in `~/.zshrc` to make it stick).

Still needed — **do this before plugging the radios in**:

```bash
sudo usermod -aG dialout $USER
```

Your account is currently in `adm cdrom sudo dip video plugdev users lpadmin
docker render kvm` — but **not `dialout`**, which is the group owning
`/dev/ttyACM*`. Without it every serial open fails with `permission denied`,
from both the CLI and `meshchat`.

Group changes only apply to new logins, so **log out and back in** afterwards
(or run `newgrp dialout` for a single shell). Verify with `groups | grep dialout`.

## Step 1 — The radios

### If they already run Meshtastic (yours do)

Nothing to flash — skip to the checks below.

<details>
<summary>If you ever need to flash a Wio Tracker L1 Pro from scratch</summary>

It is an nRF52840, so it flashes by UF2 drag-and-drop — no flashing tool:

1. Plug the node in over USB-C.
2. **Double-press RESET** quickly. A USB mass-storage drive appears
   (`WIO-TRACKER` or `NRF52BOOT`).
3. From <https://flasher.meshtastic.org>, select **Seeed Wio Tracker L1 Pro**
   and download the current stable `.uf2`. (The web flasher's serial path is
   for ESP32 targets; nRF52 hands you a UF2 to copy.)
4. Copy the `.uf2` onto that drive. The node reboots into Meshtastic itself.

Then set the radio up, one node at a time:

```bash
meshtastic --set lora.region EU_868
meshtastic --set lora.modem_preset LONG_FAST
```

Optional, and worth doing for a bench demo — the defaults generate a lot of
background traffic, which eats into the EU_868 duty cycle:

```bash
meshtastic --set telemetry.device_update_interval 3600
meshtastic --set position.gps_mode NOT_PRESENT
```
</details>

### Checking what's on them

Your two Wio Trackers already run Meshtastic, so there is nothing to flash.
Plug both in and confirm they enumerate:

```bash
ls -l /dev/serial/by-id/          # expect two entries
```

Then inspect each node, **one at a time**:

```bash
meshtastic --port /dev/ttyACM0 --info
```

Check four things on **both** nodes, because a link only forms if they match:

| Setting | Required |
|---|---|
| `region` | `EU_868` — correct for Italy **and** Slovakia |
| `modem_preset` | identical on both (e.g. `LONG_FAST`) |
| firmware version | ideally the same major version on both |
| channel 0 PSK | will be replaced in Step 4 — ignore whatever is there now |

Fix anything that doesn't match:

```bash
meshtastic --port /dev/ttyACM0 --set lora.region EU_868
meshtastic --port /dev/ttyACM0 --set lora.modem_preset LONG_FAST
```

`EU_868` is the single EU-wide region — there is no per-country setting. If a
node reports region `UNSET` it will not transmit at all. Check your boards are
the 868/915 MHz SKU; the 433 MHz variant has different RF matching. Note
`EU_868` carries a firmware-enforced **10% duty cycle**, which matters later
when you pick a rotation interval.

Before Step 4, confirm the two nodes can already hear each other on whatever
PSK they currently hold:

```bash
meshtastic --port /dev/ttyACM0 --nodes     # the other node should be listed
```

If it isn't, fix the radio link first — a QKD key cannot repair a link that
was never up.

## Step 2 — Check the software before touching hardware

```bash
go test ./...
```

This verifies the pool unwrap against both skQCI wrapping generations, cursor
persistence, AES-256-GCM round trip, tamper and wrong-key rejection, and the
full Meshtastic encode→decode path. All offline — if this fails, fix it before
blaming the radios.

## Step 3 — Take a QKD key

```bash
go run ./cmd/qkdkey
```

It prints the `key_ID`, the key as base64 and hex, how many keys remain, and
the two ready-to-paste commands. Record the `key_ID` — it is what ties this
key to an entry in your QKD system, and it is the evidence for the provenance
claim below.

## Step 4 — Load it into both radios

Run the two printed commands, **one node at a time, each plugged in alone**:

```bash
meshtastic --port /dev/ttyACM0 --ch-index 0 --ch-set psk base64:<key> --ch-set name qkd
```

Three things:

- **The link is down between the two commands.** Expected, not a fault.
- **Clear the key from your shell history afterwards** — prefix the commands
  with a space, or `history -d`.
- **Only one program may hold the USB port.** Close the CLI before Step 5.

Confirm with `meshtastic --port /dev/ttyACM0 --info` — channel 0 named
`qkd`, PSK present.

## Step 5 — Prove it works

```bash
go run ./cmd/meshchat -key-id <the key_ID from step 3>
```

With both radios on this machine, this encrypts a message under the QKD key,
transmits it from `/dev/ttyACM0`, receives it on `/dev/ttyACM1`, decrypts it,
and prints the ciphertext that actually crossed the air:

```
  plaintext   "QKD-secured hello over LoRa" (27 bytes)
  ciphertext  8f2a...c41d
              ^ this is what goes over the air: nonce + ciphertext + GCM tag

  received    "QKD-secured hello over LoRa"

RESULT: PASS - the message crossed the LoRa link and decrypted under QKD key_ID ...
```

One radio per machine instead? Use `-mode send` on one and `-mode listen` on
the other, both with the same `-key-id`.

> **Verified on this hardware, 2026-08-02.** A key from the skQCI BBM92 pool
> (`key_ID 03d0d0b3-b8c0-4a8f-aa29-f055542120ee`) was loaded as the channel
> PSK on both Wio Trackers, and messages encrypted under it crossed the LoRa
> link and decrypted on the far node in about one second:
>
> ```
> 16:46:38 sent on port 256, waiting for the other node...
> 16:46:39 [receiver] ciphertext packet on port 256 (55 bytes)
>   received    "QKD-secured hello over LoRa"
> RESULT: PASS
> ```
>
> Repeatability after the fixes below: **6 consecutive runs, 6 passes**
> (10 of 11 including the batch during which the last bug was found).

### The three things that broke it first, and how to spot them

**1. The nodes held different channel PSKs.** One had a QKD key, the other
still had Meshtastic's default `AQ==`. Nothing can cross in that state. The
signature in `-debug` output is unmistakable:

```
[receiver] packet (encrypted, or not a Data payload)
```

That line means the packet *did* arrive over the air but the node could not
decrypt it — so the radio link is fine and the keys disagree. Always compare
both nodes before blaming anything else:

```bash
meshtastic --port /dev/ttyACM0 --info | grep -oP '"psk": "\K[^"]+'
meshtastic --port /dev/ttyACM1 --info | grep -oP '"psk": "\K[^"]+'
```

**2. The nodes renumbered themselves.** A node dropped off USB and came back as
`/dev/ttyACM2` instead of `/dev/ttyACM0`, so the next run failed with `no such
file or directory` — or worse, would silently have driven the wrong radio.

**This is handled automatically now.** `ttyACM` numbers are assigned in plug
order, so they describe *when you plugged in*, not *what you plugged in*. Both
tools default to `auto` and identify each radio by its USB serial number
instead:

```
16:46:38 auto-detected node 1: /dev/serial/by-id/usb-Seeed_Studio_TRACKER_L1_4C5A...
```

Nodes are sorted by serial, so the same physical board is always node 1 no
matter what number the kernel gave it. Nothing to configure, no sudo, and it
survives power cycling. Override with `-alice`/`-bob` if you want a specific
device.

Optional, for shorter names — install the udev rules in
[`udev/`](udev/99-wio-tracker.rules):

```bash
sudo cp udev/99-wio-tracker.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
go run ./cmd/meshchat -alice /dev/wio-alice -bob /dev/wio-bob -key-id <id>
```

**If a node disconnects repeatedly, suspect the port before the node.** On this
setup two *different* nodes both died in the same USB-C adapter port while
whichever node sat in the neighbouring port ran for hours. Bus-powered hubs and
multiport AV adapters brown out during LoRa transmit spikes at 27 dBm. Check
which port is at fault with:

```bash
journalctl -k --since "-30min" | grep -iE "TRACKER|disconnect"
```

If the USB path (e.g. `3-3.1`) repeats across different serial numbers, the
port is the problem. Move that node to another port or straight into the host.

**3. The sending node's serial stream has to be drained, even though nobody
wants it.** This one is worth knowing if you write your own Meshtastic client.

`StartClientSession` makes the firmware dump its entire config — my_info, every
channel, every config block — down the serial port. If your program sends
`want_config_id` and then only ever *writes*, that dump has nowhere to go: the
kernel tty buffer fills, the node's USB writes block, and the firmware stalls
**before it ever transmits**. The symptom is a clean send with no error and
nothing on the air.

It hid behind the `-debug` flag here for an embarrassingly long time, because
`-debug` attached a listener to the sending node and that listener was what
kept the stream drained. Every `-debug` run passed; every plain run timed out.
`meshchat` now always drains both nodes, with `-debug` controlling only
whether the drained frames are logged.

**Corollary:** a drain-only listener must never block. Feeding it a channel
nobody reads just moves the stall from the kernel buffer into your own
goroutine — which is exactly what happened on the first attempt at this fix.

> **Why `meshchat` succeeds where a naive client hangs:** Meshtastic firmware
> holds a newly connected serial client in a "send nothing" state until it
> receives a `want_config_id`. Sending works without it, receiving does not.
> `Bridge.StartClientSession` sends it on connect. If you write your own
> client and it transmits fine but never receives, this is why.

## Step 6 — Demonstrate the security

Three tests. The second is the one that actually demonstrates anything.

**Test 1 — positive control.** Step 5 passes. Radios are alive and the key works.

**Test 2 — negative control.** Change node 2's key and show the link dies:

```bash
meshtastic --port /dev/ttyACM1 --ch-index 0 --ch-set psk random
go run ./cmd/meshchat -key-id <same key_ID>       # expect: RESULT: TIMEOUT
```

Node 2 is on the same frequency, same preset, in range, receiving the RF
energy — and gets nothing. Then restore the QKD key and watch it come back.
Run it in that order in front of an audience: works, breaks, works again.

**Test 3 — provenance.** Tests 1 and 2 look identical with any random key.
What makes this *QKD* is where the key came from, so show that separately:

- the `key_ID` from Step 3, next to the same ID in your skQCI pool/log;
- BBM92 entanglement-based generation, with your measured QBER and key rate
  during the session;
- if your setup can show it: the system refusing to emit key material when the
  error rate crosses the abort threshold. That is the quantum-mechanical part
  of the argument, and the only part an attacker cannot fake.

## What you can and cannot claim

Being precise here makes the work more defensible, not less.

**You can say:** the AES-256 key protecting this link was distributed by QKD
(BBM92). No classical public-key exchange — no RSA, no ECDH — was used to
establish it, so there is nothing here for a future quantum computer to break
retroactively via store-now-decrypt-later.

**You should not say:**

- **"Information-theoretically secure."** The traffic is protected by AES-256,
  which is computationally secure. Only a one-time pad — key as long as the
  message, used once — inherits QKD's unconditional guarantee. AES-256 is
  *quantum-resistant* (Grover reduces it to ~128-bit security). Different, and
  weaker, claim.
- **"100% secure end to end."** The trust boundary includes the classical
  hardware. The key sits in the Wio Tracker's flash and is readable over USB
  with `--info` by anyone with physical access, and in `.pool_key`-wrapped form
  on this machine's disk.
- **"Secure over time."** This starter uses one static key. Compromise it once
  and all traffic on that channel, past and future, is readable. Rotation is
  what the KMS in `../kms_rpi` adds, and it is the main argument for
  building it.

A defensible one-liner: **"QKD-distributed keys, classically applied"** — with
the trust boundary drawn around the site equipment.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `permission denied` on `/dev/ttyACM0` | not in `dialout`; `sudo usermod -aG dialout $USER`, then log out and back in |
| `device or resource busy` | the Meshtastic CLI or app still holds the port |
| Sends fine, never receives | missing `want_config_id` — use `StartClientSession`, as `meshchat` does |
| `RESULT: TIMEOUT` | mismatched region, modem preset or PSK; or out of range; or no antenna |
| `-debug` shows `packet (encrypted, or not a Data payload)` on the receiver | the packet crossed the air but the two nodes' channel PSKs differ |
| `no such file or directory` on a device that existed a minute ago | the node dropped off USB and renumbered — install the udev rules and use `/dev/wio-*` |
| A node disconnects repeatedly | power: bus-powered hub or USB-C AV adapter browning out on LoRa TX spikes — use a powered hub or a direct port |
| `pool key does not match this CSV` | `.pool_key` and `qkd_keys.csv` are from different machines |
| `no key with key_ID ...` | skQCI consumed it and moved it to `qkd_keys_archive.csv` |
| Wrong node re-keyed | `/dev/ttyACM0` and `1` swap across reboots — pin them with udev rules (see `udev/` in this folder) |

## Next

[../PI-GUIDE.md](../PI-GUIDE.md) sets up automatic rotation on a Raspberry Pi, which
replaces the manual Step 4 with automatic rotation, adds an audit log of every
`key_ID` used, and layers application AES-256-GCM over the channel encryption.
Point its config at this same pool with `config.example.skqci.json`.
