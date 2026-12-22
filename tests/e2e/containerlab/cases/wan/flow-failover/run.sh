#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/capture.sh"
case_name=wan/flow-failover
case_image_target=wan-ns
layout="$lab_root/topologies/wan/dual-wan"

start_wan() {
    local node=$1 prefix=$2 gateway
    gateway=$(docker exec "$node" ip -6 -o addr show dev eth1 scope link | awk '{print $4}' | cut -d/ -f1)
    test -n "$gateway"
    docker cp "$case_dir/../gateway-ns/pd_server.py" "$node:/tmp/pd_server.py"
    docker exec -d "$node" sh -c \
        'exec python3 -u /tmp/pd_server.py eth1 "$1" "$2" 56 "$(cat /sys/class/net/eth1/address)" >/tmp/pd.log 2>&1' \
        sh "$gateway" "$prefix"
    start_capture "$node" 'icmp or icmp6 or (udp and dst portrange 42101-42114)'
}

prepare_peers() {
    backup="clab-$LANDSCAPE_LAB_NAME-backup"
    docker exec "$lan_peer" ip link set eth1 address 02:00:00:00:10:07
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
    docker exec "$lan_peer" ip -6 addr add 2001:db8:1000:1::2/64 dev eth1 nodad
    docker exec "$lan_peer" ip -6 route add default via 2001:db8:1000:1::1
    docker exec "$wan" ip addr add 198.51.100.9/32 dev eth1
    start_wan "$wan" 2001:db8:1000::
    start_wan "$backup" 2001:db8:2000::
}

case_diagnostics() {
    local node
    for node in "$wan" "clab-$LANDSCAPE_LAB_NAME-backup"; do
        docker exec "$node" cat /tmp/pd.log
        docker exec "$node" tcpdump -nn -r /tmp/exchange.pcap | tail -15
    done
    router_api services/routing/status
}

run_case() {
    # Send ICMPv6 replies for the delegated prefix via the router’s link-local address.
    local router_ll
    router_ll=$(docker exec "$router" ip -6 -o addr show dev wan0 scope link | awk '{print $4}' | cut -d/ -f1)
    test -n "$router_ll"
    docker exec "$wan" ip -6 route add 2001:db8:1000::/56 via "$router_ll" dev eth1
    docker exec "$router" ip -6 addr add 2001:db8:1000:1::1/64 dev ld_sw.10 nodad
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$wan" "$backup" "$lab_root/lib/router-api.sh"
}

source "$lab_root/topologies/lan/single-wan/config.sh"
run_lab_with_config "$layout/topology.clab.yml" client generate_init_config \
    "${single_wan_config_args[@]}" --no-wan-default-route --external-iface wan1
