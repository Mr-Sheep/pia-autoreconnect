#!/usr/bin/bash

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
MAX_HANDSHAKE_AGE_SECONDS=180
CA_CERT=${1:?usage: pia-watchdog.sh <path to ca.rsa.4096.crt>}

exec 9>/run/pia-watchdog.lock
flock -n 9 || exit 0

last=$(wg show pia latest-handshakes 2>/dev/null | awk '{print $2}')
now=$(date +%s)

if [[ -z $last ]]; then
    reason="interface pia is down"
elif ((last == 0)); then
    reason="no handshake yet"
elif ((now - last > MAX_HANDSHAKE_AGE_SECONDS)); then
    reason="last handshake $((now - last))s ago"
else
    exit 0
fi

echo "$(date '+%F %T') reconnecting: $reason"
bash "$SCRIPT_DIR/auto-connect.sh" "$CA_CERT"
