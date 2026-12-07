#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
source "$lab_root/lib/capture.sh"
case_name=wan/dhcp-client
case_image_target=wan-dhcp

prepare_peers() {
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1

    # Run a real dnsmasq DHCPv4 server on the WAN peer (198.51.100.1/24).
    # dnsmasq clamps lease times to a 2m minimum, so set explicit T1=8s / T2=16s
    # options so both initial DORA acquisition and unicast T1 renew are
    # exercised quickly end-to-end.
    docker exec -d "$wan" dnsmasq \
        --no-daemon \
        --port=0 \
        --interface=eth1 \
        --bind-interfaces \
        --dhcp-range=198.51.100.50,198.51.100.60,255.255.255.0,2m \
        --dhcp-option=option:router,198.51.100.1 \
        --dhcp-option=option:T1,8 \
        --dhcp-option=option:T2,16 \
        --dhcp-leasefile=/tmp/dnsmasq.leases \
        --log-dhcp \
        --log-facility=/tmp/dnsmasq.log

    start_capture "$wan" 'udp and (port 67 or port 68)'
}

case_diagnostics() {
    docker exec "$wan" sh -c 'cat /tmp/dnsmasq.log 2>/dev/null || true'
    docker exec "$wan" sh -c 'cat /tmp/dnsmasq.leases 2>/dev/null || true'
    docker exec "$wan" tcpdump -nn -e -r /tmp/exchange.pcap || true
    docker exec "$router" ip -4 addr show dev wan0 || true
    docker exec "$router" ip -4 route show || true
}

run_case() {
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$wan" "$lab_root/lib/router-api.sh"
}

run_single_wan_lab
