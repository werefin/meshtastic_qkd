#!/usr/bin/env bash
# Key both radios with a QKD key and verify the link.
#   ./provision.sh            take the next unused key
#   ./provision.sh <key_ID>   reuse a specific key, does not consume
#   ./provision.sh --verify   report what the radios hold now

set -euo pipefail

cd "$(dirname "$0")"
export PATH="$PATH:$HOME/.local/bin"

CHANNEL_NAME="qkd"
CHANNEL_INDEX=0

die() { echo "error: $*" >&2; exit 1; }

command -v meshtastic >/dev/null || die "meshtastic CLI not found, install with: pipx install 'meshtastic[cli]'"
command -v go >/dev/null || die "go not found"

psk_of() { meshtastic --port "$1" --info 2>/dev/null | grep -oP '"psk": "\K[^"]+' | head -1; }

if [ "${1:-}" = "--verify" ]; then
    eval "$(go run ./cmd/qkdkey -devices)" || die "could not detect the nodes"
    case "$QKD_NODE1$QKD_NODE2" in
        *"not detected"*) die "both radios must be plugged in" ;;
    esac
    a=$(psk_of "$QKD_NODE1")
    b=$(psk_of "$QKD_NODE2")
    echo "node 1: ${a:-unreadable}"
    echo "node 2: ${b:-unreadable}"
    [ -n "$a" ] && [ "$a" = "$b" ] || die "the radios hold different keys"
    echo "both radios hold the same key"
    exit 0
fi

echo "1/4 taking a key from the pool"
if [ -n "${1:-}" ]; then
    eval "$(go run ./cmd/qkdkey -env -key-id "$1")" || die "no key with key_ID $1"
    echo "    reusing key_ID $QKD_KEY_ID"
else
    eval "$(go run ./cmd/qkdkey -env)" || die "could not take a key"
    echo "    took key_ID $QKD_KEY_ID"
fi

case "$QKD_NODE1$QKD_NODE2" in
    *"not detected"*) die "both radios must be plugged in, found $QKD_NODE1 $QKD_NODE2" ;;
esac
echo "    node 1 $(basename "$QKD_NODE1")"
echo "    node 2 $(basename "$QKD_NODE2")"

echo "2/4 writing the key into both radios, link is down between the writes"
for node in "$QKD_NODE1" "$QKD_NODE2"; do
    meshtastic --port "$node" \
        --ch-index "$CHANNEL_INDEX" \
        --ch-set psk "base64:$QKD_KEY_B64" \
        --ch-set name "$CHANNEL_NAME" >/dev/null 2>&1 \
        || die "failed writing the key to $node"
    echo "    keyed $(basename "$node")"
done

sleep 3   # both nodes reboot after a channel write

echo "3/4 verifying"
a=$(psk_of "$QKD_NODE1")
b=$(psk_of "$QKD_NODE2")
[ -n "$a" ] || die "could not read node 1 back"
[ "$a" = "$b" ] || die "the radios ended up with different keys, run again"
[ "$a" = "$QKD_KEY_B64" ] || die "the radios hold a key that is not the one written"
echo "    both radios hold $QKD_KEY_ID"

echo "4/4 sending a test message"
if go run ./cmd/meshchat -key-id "$QKD_KEY_ID" -timeout 45s -text "provisioned $(date +%H:%M:%S)"; then
    echo
    echo "ready. both radios hold QKD key $QKD_KEY_ID in flash."
    echo "they can be unplugged. every packet on channel $CHANNEL_NAME is"
    echo "AES-256 encrypted under that key, including phone app messages."
    echo
    echo "  send a visible message: meshtastic --port \$QKD_NODE1 --sendtext hello"
    echo "  watch the other side:   meshtastic --port \$QKD_NODE2 --listen"
    echo "  recheck the radios:     ./provision.sh --verify"
else
    die "keys match but no message crossed, check antennas, range, and that no other client holds a port"
fi
