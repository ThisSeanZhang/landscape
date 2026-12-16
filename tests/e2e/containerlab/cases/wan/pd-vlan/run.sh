#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
source "$lab_root/lib/capture.sh"
case_name=wan/pd-vlan
case_image_target=wan-ns
ns_dir="$case_dir/../gateway-ns"

prefix=2001:db8:1000
prefix_len=56
lan_net=$prefix:1
wan_ll=fe80::41

prepare_peers() {
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1

    # LAN side of the delegated prefix; nodad keeps the addresses usable at once.
    docker exec "$lan_peer" ip -6 addr add "$lan_net::2/64" dev eth1 nodad
    docker exec "$lan_peer" ip -6 route add default via "$lan_net::1"

    # Put the WAN IPv6 gateway and DHCPv6-PD responder exclusively on eth1.41.
    docker exec "$wan" sh -ec "
        ip -6 addr flush dev eth1 scope link || true
        ip link add link eth1 name eth1.41 type vlan id 41
        ip link set eth1.41 up
        ip -6 addr add $wan_ll/64 dev eth1.41 nodad
    "

    start_capture "$wan" 'vlan 41 and (icmp6 or udp port 546 or udp port 547 or (ip6 and udp and dst portrange 42001-42005))'

    docker cp "$ns_dir/pd_server.py" "$wan:/tmp/pd_server.py"
    docker exec -d "$wan" sh -c \
        'exec python3 -u /tmp/pd_server.py eth1.41 "$1" "$2" "$3" "$(cat /sys/class/net/eth1.41/address)" >/tmp/pd_server.log 2>&1' \
        sh "$wan_ll" "$prefix::" "$prefix_len"
}

case_diagnostics() {
    docker exec "$wan" cat /tmp/pd_server.log || true
    docker exec "$wan" tcpdump -nn -e -c 60 -r /tmp/exchange.pcap || true
    docker exec "$wan" ip -6 neigh show dev eth1.41 || true
    docker exec "$router" ip -br link || true
    docker exec "$router" ip -6 addr show dev wan0 || true
    docker exec "$router" ip -6 neigh show dev wan0 || true
    docker exec "$router" ip -6 route show || true
}

run_case() {
    docker exec "$router" ip -6 addr add "$lan_net::1/64" dev ld_sw.10 nodad
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$wan" "$lab_root/lib/router-api.sh" "$wan_ll"
}

run_single_wan_lab
