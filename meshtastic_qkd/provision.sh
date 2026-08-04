#!/usr/bin/env bash
# Key both radios with a QKD key and verify the link
# ./provision.sh            take the next unused key
# ./provision.sh <key_ID>   reuse a specific key, does not consume
# ./provision.sh --verify   report what the radios hold now

set -euo pipefail

cd "$(dirname "$0")"
export PATH="$PATH:$HOME/.local/bin"

CHANNEL_NAME="qkd"
CHANNEL_INDEX=0

# Same line format as internal/log: timestamp [LEVEL] ROLE[id] [TAG] message
log() { printf '%s [%s] PROVISION[%d] [%s] %s\n' "$(date '+%Y/%m/%d %H:%M:%S.%6N')" "$1" "$$" "$2" "$3"; }
info() { log INFO "$1" "$2"; }
die() { log ERROR ERR "$1" >&2; exit 1; }

# eval reports its own exit status, so command must be checked separately
take() { local out; out=$(go run ./cmd/qkdkey "$@") || return 1; eval "$out"; }

command -v meshtastic >/dev/null || die "meshtastic CLI not found, install with: pipx install 'meshtastic[cli]'"
command -v go >/dev/null || die "go not found"

psk_of() { meshtastic --port "$1" --info 2>/dev/null | grep -oP '"psk": "\K[^"]+' | head -1; }

if [ "${1:-}" = "--verify" ]; then
    take -devices || die "could not detect the nodes"
    case "$QKD_NODE1$QKD_NODE2" in
        *"not detected"*) die "both radios must be plugged in" ;;
    esac
    a=$(psk_of "$QKD_NODE1")
    b=$(psk_of "$QKD_NODE2")
    info PSK "node 1 holds ${a:-unreadable}"
    info PSK "node 2 holds ${b:-unreadable}"
    [ -n "$a" ] && [ "$a" = "$b" ] || die "the radios hold different keys"
    info OK "both radios hold the same key"
    exit 0
fi

info KEY "[1/4]: taking a key from the pool"
if [ -n "${1:-}" ]; then
    take -env -key-id "$1" || die "no key with key_ID $1"
    info KEY "reusing key_ID $QKD_KEY_ID, pool cursor unchanged"
else
    take -env || die "could not take a key"
    info KEY "took key_ID $QKD_KEY_ID"
fi

case "$QKD_NODE1$QKD_NODE2" in
    *"not detected"*) die "both radios must be plugged in, found $QKD_NODE1 $QKD_NODE2" ;;
esac
info CFG "node 1 $(basename "$QKD_NODE1")"
info CFG "node 2 $(basename "$QKD_NODE2")"

# Meshtastic CLI takes the PSK only as an argument, and /proc/PID/cmdline is world readable on a shared host another user can read the key here
info PSK "[2/4]: writing the key into both radios, link is down between the writes"
for node in "$QKD_NODE1" "$QKD_NODE2"; do
    meshtastic --port "$node" \
        --ch-index "$CHANNEL_INDEX" \
        --ch-set psk "base64:$QKD_KEY_B64" \
        --ch-set name "$CHANNEL_NAME" >/dev/null 2>&1 \
        || die "failed writing the key to $node"
    info PSK "keyed $(basename "$node")"
done

sleep 3   # both nodes reboot after a channel write

info PSK "[3/4]: reading both channels back"
a=$(psk_of "$QKD_NODE1")
b=$(psk_of "$QKD_NODE2")
[ -n "$a" ] || die "could not read node 1 back"
[ "$a" = "$b" ] || die "radios ended up with different keys, run again"
[ "$a" = "$QKD_KEY_B64" ] || die "radios hold a key that is not the one written"
info PSK "both radios hold key_ID $QKD_KEY_ID"

info SND "[4/4]: sending a test message"
if go run ./cmd/meshchat -key-id "$QKD_KEY_ID" -timeout 45s -text "provisioned $(date +%H:%M:%S)"; then
    info OK "ready, both radios hold key_ID $QKD_KEY_ID in flash and can be unplugged"
    info OK "every packet on channel $CHANNEL_NAME is AES-256 encrypted under it, phone app included"
    # Resolved paths, not variable names: this runs as a subprocess so QKD_NODE1 and QKD_NODE2 do not exist in the caller's shell
    info CFG "send a visible message: meshtastic --port $QKD_NODE1 --sendtext hello"
    info CFG "watch the other side:   meshtastic --port $QKD_NODE2 --listen"
    info CFG "recheck the radios:     ./provision.sh --verify"
    info CFG "get the paths in your own shell: eval \$(go run ./cmd/qkdkey -devices)"
    # Stable machine-readable last line for rotate.sh
    echo "QKD_KEY_ID=$QKD_KEY_ID"
else
    die "keys match but no message crossed, check antennas, range, and that no other client holds a port"
fi
