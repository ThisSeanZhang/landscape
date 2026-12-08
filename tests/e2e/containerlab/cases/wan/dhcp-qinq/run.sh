#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
source "$lab_root/lib/capture.sh"
case_name=wan/dhcp-qinq
case_image_target=wan-dhcp

prepare_peers() {
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1

    # Move the WAN peer's IP onto 802.1ad QinQ (S-VID 100 / 0x88a8, C-VID 41 / 0x8100).
    docker exec "$wan" sh -ec '
        ip addr del 198.51.100.1/24 dev eth1 || true
        ip link add link eth1 name eth1.100 type vlan protocol 802.1ad id 100
        ip link set eth1.100 up
        ip link add link eth1.100 name eth1.100.41 type vlan protocol 802.1Q id 41
        ip link set eth1.100.41 up
        ip addr add 198.51.100.1/24 dev eth1.100.41
    '

    docker exec -d "$wan" dnsmasq \
        --no-daemon \
        --port=0 \
        --interface=eth1.100.41 \
        --bind-interfaces \
        --dhcp-range=198.51.100.50,198.51.100.60,255.255.255.0,2m \
        --dhcp-option=option:router,198.51.100.1 \
        --dhcp-option=option:T1,8 \
        --dhcp-option=option:T2,16 \
        --dhcp-leasefile=/tmp/dnsmasq.leases \
        --log-dhcp \
        --log-facility=/tmp/dnsmasq.log

    start_capture "$wan" 'vlan 100 and vlan 41'
}

case_diagnostics() {
    docker exec "$wan" sh -c 'cat /tmp/dnsmasq.log 2>/dev/null || true'
    docker exec "$wan" sh -c 'cat /tmp/dnsmasq.leases 2>/dev/null || true'
    docker exec "$wan" tcpdump -nn -e -c 60 -r /tmp/exchange.pcap || true
    docker exec "$router" ip -br link || true
    docker exec "$router" ip -4 addr show dev wan0 || true
    docker exec "$router" ip -4 neigh show dev wan0 || true
    docker exec "$router" ip -4 route show || true
}

run_case() {
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$wan" "$lab_root/lib/router-api.sh"
}

run_single_wan_lab
