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
mode=${1:-}

prepare_peers() {
    if [[ -z $mode ]]; then
        docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
        docker exec "$lan_peer" ip route add default via 192.0.2.1
        docker exec "$lan_peer" ip -6 addr add "$lan_net::2/64" dev eth1 nodad
        docker exec "$lan_peer" ip -6 route add default via "$lan_net::1"
    fi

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
    docker exec "$lan_peer" ip -6 route show || true
}

check_boot() {
    # Bring up the tagged client only once the router can answer solicitations.
    docker exec "$router" timeout 45 sh -ec '
        until ip -6 -o addr show dev ld_sw.10 scope global | grep -v tentative | grep -q "$1"; do sleep 0.5; done
    ' sh "$lan_net::1/64"
    docker exec "$lan_peer" timeout 35 sh -ec '
        ip link add link eth1 name eth1.10 type vlan id 10
        ip link set eth1.10 up
        until ip -6 -o addr show dev eth1.10 | grep -v tentative | grep -q "$1:" &&
              ip -6 route show default dev eth1.10 | grep -q "proto ra"; do sleep 0.5; done
    ' sh "$lan_net"
    docker exec "$lan_peer" python3 -c 'import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).sendto(b"pd-boot", ("2001:db8:ffff::9", 42001))'
    docker exec "$wan" timeout 10 sh -ec '
        until tcpdump -nn -e -r /tmp/exchange.pcap "vlan 41 and ip6 and src net $1::/64 and udp dst port 42001" 2>/dev/null |
              grep -q "vlan 41, p 3"; do sleep 0.5; done
    ' sh "$lan_net"
    echo "PASS: SLAAC on LAN VLAN 10 from delegated /$prefix_len and IPv6 forwarding on WAN VLAN 41 PCP 3"
}

run_case() {
    if [[ $mode == --boot ]]; then
        check_boot
        return
    fi
    docker exec "$router" ip -6 addr add "$lan_net::1/64" dev ld_sw.10 nodad
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$wan" "$lab_root/lib/router-api.sh" "$wan_ll"
}

case "$mode" in
    "") run_single_wan_lab ;;
    --boot)
        run_lab_with_config "$lab_root/topologies/lan/single-wan/topology.clab.yml" client generate_init_config \
            --disable firewall,time --wan-iface wan0 --wan-mode none --wan-vid 41 --wan-pcp 3 \
            --wan-pd --wan-pd-len "$prefix_len" --lan-name Home --lan-vid 10 \
            --lan-tagged-member lan0 --lan-ip 192.0.2.1/24 --lan-ipv6 slaac
        ;;
    *) echo "Usage: $0 [--boot]" >&2; exit 2 ;;
esac
