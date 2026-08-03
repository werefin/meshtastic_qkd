#!/usr/bin/env bash
#
# rotate.sh - re-key both radios with a fresh QKD key on an interval.
#
#   ./rotate.sh              # rotate every 30 minutes
#   ./rotate.sh 3600         # rotate every hour
#
# Each cycle takes the next unused key from the pool, writes it into both
# radios, verifies they agree, and confirms a message still crosses. Between
# cycles the radios run unattended - the key lives in their flash.
#
# EU_868 enforces a 10% duty cycle and re-keying costs a few packets, so
# intervals below ~600s are not sensible.

set -uo pipefail
cd "$(dirname "$0")"

INTERVAL="${1:-1800}"

if (( INTERVAL < 300 )); then
    echo "refusing to rotate faster than every 300s - EU_868 duty cycle" >&2
    exit 1
fi

# Same line format as internal/log: timestamp [LEVEL] ROLE[ID] [TAG] message
log() { printf '%s [%s] ROTATOR[%d] [%s] %s\n' "$(date '+%Y/%m/%d %H:%M:%S.%6N')" "$1" "$$" "$2" "$3"; }

log INFO ROT "starting key rotation every ${INTERVAL}s"
trap 'log INFO ROT "stopping on signal"; exit 0' INT TERM

cycle=0
while true; do
    cycle=$((cycle + 1))
    started=$(date +%s)
    log INFO ROT "cycle ${cycle} starting"

    if out=$(./provision.sh 2>&1); then
        key_id=$(grep -oP 'key_ID \K[0-9a-f-]{36}' <<<"$out" | head -1)
        log INFO OK "cycle ${cycle} complete in $(( $(date +%s) - started ))s, radios now keyed with ${key_id:-unknown}"
    else
        # Do not exit: a transient USB or RF hiccup should not end the run.
        # The radios keep working under their previous key until the next cycle.
        log ERROR ERR "cycle ${cycle} failed - radios keep their previous key, retrying next cycle"
        printf '%s\n' "$out" | tail -6 | sed 's/^/    /' >&2
    fi

    log INFO ROT "sleeping ${INTERVAL}s until cycle $((cycle + 1))"
    sleep "$INTERVAL"
done
