#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/capture.sh"
source "$lab_root/lib/lan.sh"
case_name=lan/multi
# Includes tcpdump, bpftool and Scapy for the DNS probes.
case_image_target=wan-ns
layout="$lab_root/topologies/lan/multi"

prepare_peers() {
    trunk="clab-$LANDSCAPE_LAB_NAME-trunk"
    proxy="clab-$LANDSCAPE_LAB_NAME-proxy"
    if [[ ${E2E_LAN_XDP:-0} != 0 ]]; then
        # Containerlab defaults to jumbo frames. Native veth XDP requires
        # a single-buffer MTU on both ends of each accelerated link.
        local dev node
        for dev in lan0 lan1 lan2 wan0; do
            docker exec "$router" ip link set "$dev" mtu 1500
        done
        # The veth peer must have an XDP receiver for ndo_xdp_xmit.
        "${CLANG:-clang}" -O2 -target bpf -x c -c -o peer.o - <<'EOF'
__attribute__((section("xdp"),used)) int receive(void *ctx) { return 2; /* XDP_PASS */ }
EOF
        for node in "$lan_peer" "$trunk" "clab-$LANDSCAPE_LAB_NAME-access" "$wan"; do
            docker exec "$node" ip link set eth1 mtu 1500
            docker cp peer.o "$node:/tmp/"
            docker exec --privileged "$node" ip link set eth1 xdpdrv obj /tmp/peer.o sec xdp
        done
        case_router_args=(--try-xdp)
        if [[ $E2E_LAN_XDP == mixed ]]; then
            case_router_args+=("$(docker exec "$router" cat /sys/class/net/lan1/ifindex)")
        fi
    fi
    # Each tagged endpoint needs its own local routing table, even when the
    # router sends the frame back over the same trunk.
    docker exec "$trunk" sh -ec '
        for vid in 20 30; do
            ip netns add "v$vid"
            ip link add link eth1 name "eth1.$vid" address "02:00:00:00:$vid:09" type vlan id "$vid"
            ip link set "eth1.$vid" netns "v$vid"
            ip -n "v$vid" link set lo up
            ip -n "v$vid" link set "eth1.$vid" up
        done
    '
    # Use the real proxy peer, and expose only its inspect identity to Landscape.
    proxy_id=$(docker inspect --format '{{.Id}}' "$proxy")
    docker cp "$case_dir/docker_info.py" "$router:/tmp/"
    docker exec -d "$router" sh -ec 'exec python3 /tmp/docker_info.py "$@" >/tmp/docker-info.log 2>&1' sh "$proxy_id" "/$proxy"
    docker exec "$router" timeout 5 sh -ec 'until test -S /var/run/docker.sock; do sleep 0.1; done'
    start_capture "$trunk" 'ip or ip6 or vlan'
    start_capture "$lan_peer" 'ip or ip6 or vlan'
    start_capture "$proxy" 'ip or ip6 or vlan'
}

case_diagnostics() {
    docker exec "$router" ip neigh
    docker exec "$router" tc filter show dev lan1 ingress
    docker exec "$router" cat /tmp/docker-info.log
    docker exec "$trunk" ip -br addr
    docker exec "$trunk" ip -n v20 -br addr
    docker exec "$trunk" ip -n v30 -br addr
}

generate_multi_config() {
    generate_init_config "$@"
    # Orphans can only be imported. These two records have no LAN or WAN references.
    printf '\n'
    cat "$case_dir/orphans.toml"
}

run_case() {
    add_tagged_lan 20 lan1
    add_tagged_lan 30 lan1
    local probe=("$case_dir/probe.py" "$LANDSCAPE_LAB_NAME" "$lab_root/lib/router-api.sh" "$proxy_id")
    python3 -I -u "${probe[@]}"
    docker exec "$router" timeout 40 sh -ec '
        pid=$(cat /tmp/landscape.pid)
        test -f /var/lib/landscape/landscape_init.lock
        kill -TERM "$pid"
        while test -e "/proc/$pid/exe"; do sleep 0.2; done
    '
    start_router
    python3 -I -u "${probe[@]}" --after-restart
}

source "$lab_root/topologies/lan/single-wan/config.sh"
run_lab_with_config "$layout/topology.clab.yml" client generate_multi_config \
    "${single_wan_config_args[@]}" --lan-member lan1 --external-iface lan2
