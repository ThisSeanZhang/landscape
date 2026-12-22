#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/lan.sh"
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

# On first boot the WAN VLAN does not exist until we create it via the API.
ready() {
    router_api services/lan-networks >/dev/null || return 1
    docker exec "$router" ip -4 -o addr show dev ld_sw.10 | grep -q 'inet 192\.0\.2\.1/24 ' || return 1
    docker exec "$router" tc filter show dev lan0 ingress | grep -q tc_lan_member
}

configure_trunk() {
    add_tagged_lan 20 lan0
    router_api interfaces/vlan --json '{"parent_iface_name":"lan0","vlan_id":41,"name":"wan0"}' >/dev/null
    router_api interfaces/zone --json '{"iface_name":"wan0","zone":"wan"}' >/dev/null
    router_api services/wan --json '{"iface_name":"wan0","enable":true}' >/dev/null
    router_api services/wan-links --json '{
        "name": "test-wan",
        "attach_iface_name": "wan0",
        "session": {"v4": {"enable": true, "model": {
            "t": "static", "ipv4": "198.51.100.2", "ipv4_mask": 24,
            "default_router": true, "default_router_ip": "198.51.100.1"
        }}},
        "nat": {"enable": true}
    }' >/dev/null
}

trunk_ready() {
    router_api services/wan-links/status | python3 -c '
import json, sys
link, = json.load(sys.stdin)["data"].values()
sys.exit(not all(link[s]["t"] == "running" for s in ("ipv4", "nat4")))
' || return 1
    docker exec "$router" sh -ec '
        tc filter show dev wan0 ingress | grep -q tc_wan_ingress_
        ip -4 -o addr show dev wan0 | grep -q "inet 198\.51\.100\.2/24 "
        ip -4 -o addr show dev ld_sw.20 | grep -q "inet 10\.0\.20\.1/24 "
    '
}

check_trunk() {
    local deadline=$((SECONDS + 30))
    until trunk_ready 2>/dev/null; do
        if (( SECONDS >= deadline )); then
            router_api services/wan-links/status >&2
            return 1
        fi
        sleep 0.25
    done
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
    configure_trunk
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
    check_trunk restart
    docker exec "$router" ip -br link show lan0.42 | grep -w DOWN
}

run_lab_with_config "$layout/topology.clab.yml" client generate_init_config \
    --disable time --lan-name Home --lan-vid 10 --lan-member lan0 --lan-ip 192.0.2.1/24 \
    --lan-dhcp-range 192.0.2.100-192.0.2.150 --lan-dhcp-lease 600
