#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
case_name=lan/single-arm
layout="$lab_root/topologies/lan/single-arm"

prepare_peers() {
    guest="clab-$LANDSCAPE_LAB_NAME-guest"
    switch="clab-$LANDSCAPE_LAB_NAME-switch"
    docker exec "$switch" sh -ec '
        ip link add sw type bridge vlan_filtering 1 vlan_default_pvid 0
        ip link set sw up
        for port in trunk access guest isp; do
            ip link set "$port" master sw
            ip link set "$port" up
        done
        bridge vlan add dev access vid 10 pvid untagged
        bridge vlan add dev trunk vid 10 pvid untagged
        bridge vlan add dev guest vid 20 pvid untagged
        bridge vlan add dev trunk vid 20
        bridge vlan add dev trunk vid 41
        bridge vlan add dev isp vid 41 pvid untagged
    '
    docker exec "$guest" ip addr add 10.0.20.10/24 dev eth1
    docker exec "$guest" ip route add default via 10.0.20.1
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
    if [[ ${E2E_LAN_XDP:-0} == 1 ]]; then
        docker exec "$router" ip link set lan0 mtu 1500
        docker exec "$switch" ip link set trunk mtu 1500
        # A veth peer needs an XDP receiver to support native XDP redirects.
        "${CLANG:-clang}" -O2 -target bpf -x c -c -o peer.o - <<'C'
__attribute__((section("xdp"),used)) int receive(void *ctx) { return 2; }
C
        docker cp peer.o "$switch:/tmp/"
        docker exec --privileged "$switch" ip link set trunk xdpdrv obj /tmp/peer.o sec xdp
        case_router_args=(--try-xdp "$(docker exec "$router" cat /sys/class/net/lan0/ifindex)")
    fi
}

case_diagnostics() {
    docker exec "$switch" bridge vlan show
    docker exec "$switch" bridge fdb show br sw
    docker exec "$router" ip -d link show wan0
    docker exec "$router" ip neigh
}

check_trunk() {
    docker exec "$router" ip -d link show wan0 | grep -q 'vlan protocol 802.1Q id 41 '
    docker exec "$router" ip link show wan0 | grep -q 'wan0@lan0'
    docker exec "$router" bridge vlan show dev lan0 | grep -q '10 PVID Egress Untagged'
    if [[ ${E2E_LAN_XDP:-0} == 1 ]]; then
        docker exec "$router" ip -d link show lan0 | grep -q 'prog/xdp'
    fi
    LANDSCAPE_LAB_NAME="$LANDSCAPE_LAB_NAME-$1-native" bash "$lab_root/lib/check-forward.sh" "$lan_peer" "$wan"
    LANDSCAPE_LAB_NAME="$LANDSCAPE_LAB_NAME-$1-tagged" bash "$lab_root/lib/check-forward.sh" "$guest" "$wan"
    local wan_mac
    wan_mac=$(docker exec "$router" cat /sys/class/net/wan0/address)
    docker exec "$switch" bridge fdb show br sw | grep -F "$wan_mac dev trunk vlan 41 master sw"
    if docker exec "$router" bridge vlan show dev lan0 | grep -qw 41; then
        echo "WAN VID 41 unexpectedly joined the LAN bridge" >&2
        return 1
    fi
}

run_case() {
    check_trunk initial
    router_api interfaces/vlan --json '{"parent_iface_name":"lan0","vlan_id":42}'
    router_api interfaces/lan0.42/boot/false -X POST
    docker exec "$router" timeout 40 sh -ec '
        pid=$(cat /tmp/landscape.pid)
        test -f /var/lib/landscape/landscape_init.lock
        kill -TERM "$pid"
        while test -e "/proc/$pid/exe"; do sleep 0.2; done
    '
    # Force the restart to recreate the VLAN from persisted configuration.
    if docker exec "$router" ip link show wan0 >/dev/null 2>&1; then
        docker exec "$router" ip link del wan0
    fi
    docker exec "$router" ip link del lan0.42
    start_router
    docker exec "$router" ip -br link show lan0.42 | grep -w DOWN
    check_trunk restart
}

run_lab "$layout/topology.clab.yml" "$layout/landscape_init.toml" client
