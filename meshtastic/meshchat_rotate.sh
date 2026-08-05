#!/usr/bin/env bash
# Rotate the QKD key meshchat uses on an interval, app layer only, no
# channel write and no radio reboot, so it never drops a Bluetooth session.
# Use this for frequent, unattended rotation; keep rotate.sh for the slow,
# occasional channel-level refresh.
#
# ./meshchat_rotate.sh          every 5 minutes
# ./meshchat_rotate.sh 60       every 60 seconds
#
# A failed cycle backs off exponentially, doubling up to a cap, instead of
# hammering the radios, then returns to the normal interval on the next
# success. A failure here never touches the channel PSK or device config,
# it only means one round trip did not complete in time.

set -uo pipefail
cd "$(dirname "$0")"

INTERVAL="${1:-300}"
MAX_BACKOFF=$((INTERVAL * 8))

# Own cursor, separate from rotate.sh's state/pool_cursor.json, so the two
# loops never race over the same cursor file if run at the same time
STATE="state/meshchat_cursor.json"

log() { printf '%s [%s] MSGLOOP[%d] [%s] %s\n' "$(date '+%Y/%m/%d %H:%M:%S.%6N')" "$1" "$$" "$2" "$3"; }

if [ "$INTERVAL" -lt 60 ]; then
    log ERROR ERR "refusing to rotate faster than every 60s" >&2
    exit 1
fi

log INFO ROT "starting, interval ${INTERVAL}s, app layer only, no reboot"
trap 'log INFO ROT "stopping"; exit 0' INT TERM

backoff="$INTERVAL"
cycle=0
while true; do
    cycle=$((cycle + 1))

    if out=$(go run ./cmd/meshchat -state "$STATE" -timeout 30s -text "auto-rotate cycle ${cycle}" 2>&1); then
        key_id=$(grep -oP 'key_ID \K[0-9a-f-]{36}' <<<"$out" | tail -1)
        log INFO OK "cycle ${cycle} passed, key ${key_id:-unknown}"
        backoff="$INTERVAL"
    else
        log ERROR ERR "cycle ${cycle} failed, backing off to ${backoff}s"
        printf '%s\n' "$out" | tail -6 >&2
        backoff=$((backoff * 2))
        [ "$backoff" -gt "$MAX_BACKOFF" ] && backoff="$MAX_BACKOFF"
    fi

    sleep "$backoff"
done
