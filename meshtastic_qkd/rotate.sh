#!/usr/bin/env bash
# Rekey both radios with a fresh QKD key on an interval
# ./rotate.sh        every 30 minutes
# ./rotate.sh 3600   every hour
# Below 300s it refuses, EU_868 enforces a 10 percent duty cycle

set -uo pipefail
cd "$(dirname "$0")"

INTERVAL="${1:-1800}"

# Same line format as internal/log: timestamp [LEVEL] ROLE[id] [TAG] message
log() { printf '%s [%s] ROTATOR[%d] [%s] %s\n' "$(date '+%Y/%m/%d %H:%M:%S.%6N')" "$1" "$$" "$2" "$3"; }

if [ "$INTERVAL" -lt 300 ]; then
    log ERROR ERR "refusing to rotate faster than every 300s, EU_868 duty cycle" >&2
    exit 1
fi

log INFO ROT "starting, interval ${INTERVAL}s"
trap 'log INFO ROT "stopping"; exit 0' INT TERM

cycle=0
while true; do
    cycle=$((cycle + 1))
    started=$(date +%s)
    log INFO ROT "cycle ${cycle} starting"

    if out=$(./provision.sh 2>&1); then
        key_id=$(grep -oP '^QKD_KEY_ID=\K.*' <<<"$out" | tail -1)
        log INFO OK "cycle ${cycle} done in $(( $(date +%s) --> started ))s, key ${key_id:-unknown}"
    else
        # Transient USB or RF fault must not end the run, the radios keep their previous key until the next cycle
        log ERROR ERR "cycle ${cycle} failed, radios keep the previous key"
        printf '%s\n' "$out" | tail -6 >&2
    fi

    log INFO ROT "sleeping ${INTERVAL}s until cycle $((cycle + 1))"
    sleep "$INTERVAL"
done
