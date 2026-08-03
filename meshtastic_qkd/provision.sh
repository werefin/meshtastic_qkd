#!/usr/bin/env bash
#
# provision.sh - one command to key both Wio Trackers with a QKD key and
# verify the link, after which they can be unplugged and used normally.
#
#   ./provision.sh                    # take the next unused key from the pool
#   ./provision.sh <key_ID>           # re-use a specific key (does not consume)
#   ./provision.sh --verify           # just check what the radios currently hold
#
# After this succeeds the key lives in each radio's flash. They no longer need
# a computer: power them from USB or battery and every message on channel 0 -
# including ordinary text messages you type in the phone app - is AES-256
# encrypted under that QKD key.

set -euo pipefail

cd "$(dirname "$0")"
export PATH="$PATH:$HOME/.local/bin"

CHANNEL_NAME="qkd"
CHANNEL_INDEX=0

die() { printf '\n\033[31merror:\033[0m %s\n\n' "$*" >&2; exit 1; }
step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }

command -v meshtastic >/dev/null || die "meshtastic CLI not found. Install it with: pipx install 'meshtastic[cli]'"
command -v go >/dev/null || die "go not found"

# --- what the radios currently hold -----------------------------------------

psk_of() { meshtastic --port "$1" --info 2>/dev/null | grep -oP '"psk": "\K[^"]+' | head -1; }

if [[ "${1:-}" == "--verify" ]]; then
    step "Reading both radios"
    eval "$(go run ./cmd/qkdkey -devices)" || die "could not detect the nodes"
    case "$QKD_NODE1$QKD_NODE2" in
        *"not detected"*) die "both Wio Trackers must be plugged in" ;;
    esac
    a=$(psk_of "$QKD_NODE1"); b=$(psk_of "$QKD_NODE2")
    printf '  node 1: %s\n  node 2: %s\n' "${a:-<unreadable>}" "${b:-<unreadable>}"
    [[ -n "$a" && "$a" == "$b" ]] && ok "both radios hold the same key" || die "the two radios hold DIFFERENT keys"
    exit 0
fi

# --- pick a key --------------------------------------------------------------

step "1/4  Taking a key from the QKD pool"

if [[ -n "${1:-}" ]]; then
    eval "$(go run ./cmd/qkdkey -env -key-id "$1")" || die "no key with key_ID $1 in the pool"
    ok "using existing key_ID $QKD_KEY_ID (pool cursor not advanced)"
else
    eval "$(go run ./cmd/qkdkey -env)" || die "could not take a key from the pool"
    ok "took fresh key_ID $QKD_KEY_ID"
fi

case "$QKD_NODE1$QKD_NODE2" in
    *"not detected"*) die "both Wio Trackers must be plugged in (found: $QKD_NODE1 / $QKD_NODE2)" ;;
esac
ok "node 1: $(basename "$QKD_NODE1")"
ok "node 2: $(basename "$QKD_NODE2")"

# --- load it onto both radios ------------------------------------------------

step "2/4  Writing the key into both radios"
printf '      (the link is down between these two writes - that is expected)\n'

for node in "$QKD_NODE1" "$QKD_NODE2"; do
    meshtastic --port "$node" \
        --ch-index "$CHANNEL_INDEX" \
        --ch-set psk "base64:$QKD_KEY_B64" \
        --ch-set name "$CHANNEL_NAME" >/dev/null 2>&1 \
        || die "failed writing the key to $node"
    ok "keyed $(basename "$node")"
done

sleep 3   # let both nodes finish rebooting after the channel write

# --- verify they agree -------------------------------------------------------

step "3/4  Verifying both radios hold the same key"

a=$(psk_of "$QKD_NODE1"); b=$(psk_of "$QKD_NODE2")
[[ -n "$a" ]] || die "could not read node 1's channel back"
[[ "$a" == "$b" ]] || die "the radios ended up with different keys - re-run this script"
[[ "$a" == "$QKD_KEY_B64" ]] || die "the radios hold a key that is not the one we just wrote"
ok "both radios hold QKD key $QKD_KEY_ID"

# --- prove a message crosses -------------------------------------------------

step "4/4  Sending a test message over the air"

if go run ./cmd/meshchat -key-id "$QKD_KEY_ID" -timeout 45s -text "provisioned $(date +%H:%M:%S)"; then
    cat <<EOF

$(printf '\033[32m════ READY ════\033[0m')

Both radios now hold QKD key $QKD_KEY_ID in flash.

You can unplug them. They do not need a computer to communicate: power them
from USB or a battery and every packet on channel "$CHANNEL_NAME" - including
ordinary text messages from the Meshtastic phone app - is AES-256 encrypted
under that QKD key.

  Send a visible message:  meshtastic --port \$QKD_NODE1 --sendtext "hello"
  Watch the other side:    meshtastic --port \$QKD_NODE2 --listen
  Re-check the radios:     ./provision.sh --verify

EOF
else
    die "the radios hold matching keys but no message crossed - check antennas, range and that no other Meshtastic client holds a port"
fi
