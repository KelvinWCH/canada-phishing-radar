#!/bin/sh
set -eu
latest_handshake=$(wg show wg0 latest-handshakes 2> /dev/null | awk 'NR == 1 { print $2 }')
[ -n "$latest_handshake" ] && [ "$latest_handshake" -gt 0 ] || exit 1
[ $(( $(date +%s) - latest_handshake )) -lt 180 ] || exit 1
ip -4 route show default | grep -q 'dev wg0'
