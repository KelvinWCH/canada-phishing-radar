#!/usr/bin/env bash
set -euo pipefail

CHAIN=PHISHING-RADAR
LAN_SUBNET=192.0.2.0/24
SITE_PORT=8088
WIREGUARD_PORT=51820
BRIDGE_SUBNETS=(198.51.100.0/28 10.231.51.0/28)
APP_FOLDER="${PHISHING_RADAR_APP_FOLDER:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RELAY_FOLDER="$APP_FOLDER/data/vpn/relays"
IPTABLES=$(command -v iptables-legacy || command -v iptables || echo iptables)

mode="${1:---dry-run}"

run() {
  if [[ "$mode" == "--dry-run" ]]; then
    echo "$IPTABLES $*"
  else
    "$IPTABLES" "$@"
  fi
}

relay_addresses() {
  { cat "$RELAY_FOLDER"/*.txt 2>/dev/null || true; } \
    | awk '{ print $2 }' \
    | { grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || true; } \
    | sort -u
}

require_relays() {
  relays=$(relay_addresses)
  if [[ -z "$relays" ]]; then
    echo "No relay addresses in $RELAY_FOLDER; run deploy.sh first. Nothing changed." >&2
    exit 1
  fi
}

remove_rules() {
  local subnet
  for subnet in "${BRIDGE_SUBNETS[@]}"; do
    while "$IPTABLES" -C DOCKER-USER -s "$subnet" -j "$CHAIN" 2>/dev/null; do
      "$IPTABLES" -D DOCKER-USER -s "$subnet" -j "$CHAIN"
    done
    while "$IPTABLES" -C DOCKER-USER -d "$subnet" -j "$CHAIN" 2>/dev/null; do
      "$IPTABLES" -D DOCKER-USER -d "$subnet" -j "$CHAIN"
    done
  done
  if "$IPTABLES" -n -L "$CHAIN" >/dev/null 2>&1; then
    "$IPTABLES" -F "$CHAIN"
    "$IPTABLES" -X "$CHAIN"
  fi
}

add_rules() {
  local subnet address
  run -N "$CHAIN"
  run -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  run -A "$CHAIN" -s "$LAN_SUBNET" -d "${BRIDGE_SUBNETS[0]}" -p tcp --dport "$SITE_PORT" -j RETURN
  for subnet in "${BRIDGE_SUBNETS[@]}"; do
    for address in $relays; do
      run -A "$CHAIN" -s "$subnet" -d "$address" -p udp --dport "$WIREGUARD_PORT" -j RETURN
    done
  done
  run -A "$CHAIN" -j DROP
  for subnet in "${BRIDGE_SUBNETS[@]}"; do
    run -I DOCKER-USER -s "$subnet" -j "$CHAIN"
    run -I DOCKER-USER -d "$subnet" -j "$CHAIN"
  done
}

case "$mode" in
  --dry-run)
    require_relays
    add_rules
    ;;
  --apply)
    require_relays
    remove_rules
    add_rules
    echo "Applied. Check the site from the LAN, then run: deploy/jetson/radar.sh preflight"
    ;;
  --remove)
    remove_rules
    echo "Removed."
    ;;
  *)
    sed -n '2,17p' "$0"
    exit 2
    ;;
esac
