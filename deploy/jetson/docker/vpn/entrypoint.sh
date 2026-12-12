#!/bin/sh
set -eu

interface=wg0
mullvad_dns=10.64.0.1
wireguard_port=51820
relay_file=${RELAY_FILE:-/etc/radar-vpn/relays.txt}
lan_subnet=${LAN_SUBNET:-}
input_ports=${INPUT_PORTS:-}
control_folder=${CONTROL_FOLDER:-/control}
secret_file=${WIREGUARD_SECRET_FILE:-/run/secrets/wireguard}
private_networks='10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10'
ipv4_pattern='^([0-9]{1,3}\.){3}[0-9]{1,3}$'

log() {
  printf 'vpn: %s\n' "$*" >&2
}

fail() {
  log "$*"
  exit 1
}

is_public_ipv4() {
  printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$' || return 1
  saved_ifs=$IFS
  IFS=.
  set -- $1
  IFS=$saved_ifs
  for octet in "$@"; do
    [ "$octet" -le 255 ] || return 1
  done
  case "$1.$2" in
    0.* | 10.* | 127.* | 169.254 | 192.168) return 1 ;;
  esac
  case "$1.$2.$3" in
    192.0.0 | 192.0.2 | 198.51.100 | 203.0.113) return 1 ;;
  esac
  [ "$1" -ge 224 ] && return 1
  [ "$1" -eq 100 ] && [ "$2" -ge 64 ] && [ "$2" -le 127 ] && return 1
  [ "$1" -eq 172 ] && [ "$2" -ge 16 ] && [ "$2" -le 31 ] && return 1
  [ "$1" -eq 198 ] && [ "$2" -ge 18 ] && [ "$2" -le 19 ] && return 1
  return 0
}

[ -c /dev/net/tun ] || fail 'Pass /dev/net/tun to this container.'
[ -r "$secret_file" ] || fail "Can't read the WireGuard secret file $secret_file."
private_key=$(sed -n 's/^WIREGUARD_PRIVATE_KEY=//p' "$secret_file" | head -n 1)
printf '%s\n' "$private_key" | grep -Eq '^[A-Za-z0-9+/]{43}=$' ||
  fail 'The WireGuard secret file has no valid WIREGUARD_PRIVATE_KEY.'
address=$(sed -n 's/^WIREGUARD_ADDRESSES=//p' "$secret_file" | head -n 1 | tr ',' '\n' |
  grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}/32$' | head -n 1 || true)
[ -n "$address" ] || fail 'WIREGUARD_ADDRESSES needs an IPv4 /32 address.'
[ -s "$relay_file" ] || fail "No relays listed in $relay_file."

relay=$(grep -E '^[a-z0-9-]+ ([0-9]{1,3}\.){3}[0-9]{1,3} [A-Za-z0-9+/]{43}=$' "$relay_file" | shuf -n 1 || true)
[ -n "$relay" ] || fail "No valid relay line in $relay_file."
set -- $relay
relay_name=$1
relay_ip=$2
relay_public_key=$3
is_public_ipv4 "$relay_ip" || fail "Relay $relay_name has no public address; refusing to send WireGuard there."

default_route=$(ip -4 route show default)
gateway=$(printf '%s\n' "$default_route" | awk '{ for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit } }')
device=$(printf '%s\n' "$default_route" | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
printf '%s\n' "$gateway" | grep -Eq "$ipv4_pattern" && [ -n "$device" ] ||
  fail 'No Docker network default route was found.'

set_up_firewall() {
  for command in ip6tables-legacy iptables-legacy; do
    "$command" -P INPUT DROP
    "$command" -P FORWARD DROP
    "$command" -P OUTPUT DROP
    "$command" -F
    "$command" -A INPUT -i lo -j ACCEPT
    "$command" -A OUTPUT -o lo -j ACCEPT
  done
  iptables-legacy -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables-legacy -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for port in $(printf '%s' "$input_ports" | tr ',' ' '); do
    iptables-legacy -A INPUT -i "$device" -s "$gateway/32" -p tcp --dport "$port" -m conntrack --ctstate NEW -j ACCEPT
    if [ -n "$lan_subnet" ]; then
      iptables-legacy -A INPUT -i "$device" -s "$lan_subnet" -p tcp --dport "$port" -m conntrack --ctstate NEW -j ACCEPT
    fi
  done
  iptables-legacy -A OUTPUT -o "$device" -d "$relay_ip/32" -p udp --dport "$wireguard_port" -j ACCEPT
  for protocol in udp tcp; do
    iptables-legacy -A OUTPUT -o "$interface" -d "$mullvad_dns/32" -p "$protocol" --dport 53 -j ACCEPT
  done
  for network in $private_networks; do
    iptables-legacy -A OUTPUT -o "$interface" -d "$network" -j DROP
  done
  iptables-legacy -A OUTPUT -o "$interface" -j ACCEPT
}

set_up_routes() {
  ip -4 route replace "$relay_ip/32" via "$gateway" dev "$device"
  if [ -n "$lan_subnet" ]; then
    ip -4 route replace "$lan_subnet" via "$gateway" dev "$device"
  fi
  ip -4 route replace unreachable "$mullvad_dns/32" metric 4096
  ip -4 route del default 2> /dev/null || true
  while ip -6 route del default 2> /dev/null; do :; done
}

write_wireguard_config() {
  (
    umask 077
    mkdir -p /run/wireguard
    cat > /run/wireguard/wg0.conf << EOF
[Interface]
PrivateKey = $private_key

[Peer]
PublicKey = $relay_public_key
Endpoint = $relay_ip:$wireguard_port
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
  )
}

route_through_tunnel() {
  ip -4 route replace "$mullvad_dns/32" dev "$interface"
  ip -4 route replace default dev "$interface"
}

connect() {
  for _ in $(seq 50); do
    ip link show "$interface" > /dev/null 2>&1 && break
    sleep 0.2
  done
  wg setconf "$interface" /run/wireguard/wg0.conf &&
    ip -4 address replace "$address" dev "$interface" &&
    ip link set dev "$interface" mtu 1380 up &&
    route_through_tunnel
}

write_state() {
  temporary_state=''
  temporary_state=$(mktemp "$control_folder/.state.XXXXXX") &&
    printf '%s\n' "$1" > "$temporary_state" &&
    chmod 0644 "$temporary_state" &&
    mv -f "$temporary_state" "$control_folder/state" ||
    {
      [ -z "$temporary_state" ] || rm -f "$temporary_state"
      log "Could not record the tunnel state ($1)."
    }
}

prepare_control_folder() {
  mkdir -p "$control_folder"
  chmod 1777 "$control_folder"
  rm -f "$control_folder/request" "$control_folder"/.state.*
}

apply_request() {
  request=''
  if [ -f "$control_folder/request" ] && [ ! -L "$control_folder/request" ]; then
    request=$(timeout 2 head -c 8 "$control_folder/request" 2> /dev/null || true)
  fi
  if [ "$request" = down ] && [ "$tunnel_state" = up ]; then
    ip link set dev "$interface" down
    tunnel_state=down
    log 'Tunnel taken down on request (kill switch test).'
  elif [ "$request" = up ] && [ "$tunnel_state" = down ]; then
    ip link set dev "$interface" up && route_through_tunnel
    tunnel_state=up
    log 'Tunnel brought back up on request.'
  fi
  write_state "$tunnel_state"
}

set_up_firewall
log "Firewall up: only WireGuard to $relay_name and tunnel traffic may leave."
set_up_routes
write_wireguard_config
prepare_control_folder

wireguard=''
tunnel_state=down
trap '[ -z "$wireguard" ] || kill "$wireguard" 2> /dev/null; exit 0' TERM INT
while :; do
  wireguard-go --foreground "$interface" &
  wireguard=$!
  if ! connect; then
    kill "$wireguard" 2> /dev/null || true
    fail 'Could not configure the WireGuard tunnel.'
  fi
  tunnel_state=up
  rm -f "$control_folder/request"
  write_state up
  log "Tunnel $interface is up through Mullvad relay $relay_name."
  while kill -0 "$wireguard" 2> /dev/null; do
    apply_request
    sleep 1
  done
  tunnel_state=down
  write_state down
  log 'WireGuard stopped; internet access stays blocked. Restarting in 5 seconds.'
  sleep 5
done
