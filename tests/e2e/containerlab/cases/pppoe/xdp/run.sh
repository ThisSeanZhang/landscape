#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/capture.sh"
case_name=pppoe/xdp
case_image_target=pppoe-xdp
case_router_args=(--try-xdp)

prepare_peers() {
    local node
    # veth needs a single-buffer MTU and an XDP receiver at the far end for redirect.
    "${CLANG:-clang}" -O2 -target bpf -x c -c -o peer.o - <<'BPF'
__attribute__((section("xdp"),used)) int receive(void *ctx) { return 2; }
BPF
    docker exec "$router" ip link set lan0 mtu 1500
    docker exec "$router" ip link set wan0 mtu 1500 address 02:00:00:00:01:01
    for node in "$lan_peer" "$wan"; do
        docker exec "$node" ip link set eth1 mtu 1500
        docker cp peer.o "$node:/tmp/"
        docker exec --privileged "$node" ip link set eth1 xdpdrv obj /tmp/peer.o sec xdp
        docker cp "$case_dir/probe.py" "$node:/tmp/"
    done
    docker exec "$lan_peer" sh -ec '
        ip addr add 192.0.2.10/24 dev eth1
        ip route add default via 192.0.2.1
        ip -6 addr add 2001:db8:1000:1::2/64 dev eth1 nodad
        ip -6 route add default via 2001:db8:1000:1::1
    '
    docker exec "$wan" sh -ec '
        test -c /dev/ppp
        ip link set eth1 address 02:00:00:00:01:02
        ip addr add 203.0.113.53/32 dev lo
        ip -6 addr add 2001:db8:ffff::9/128 dev lo
        printf "lab * lab *\n" > /etc/ppp/pap-secrets
        chmod 600 /etc/ppp/pap-secrets
        printf "%s\n" require-pap refuse-chap refuse-mschap refuse-mschap-v2 refuse-eap \
            nobsdcomp nodeflate "logfile /tmp/pppd.log" +ipv6 "ipv6 ::41," \
            "lcp-echo-interval 2" "lcp-echo-failure 4" >/tmp/ac-options
    '
    # Only capture discovery, LCP and IP. The authentication exchange is irrelevant.
    start_capture "$wan" 'ether proto 0x8863 or (ether proto 0x8864 and (ether[20:2] = 0xc021 or ether[20:2] = 0x0057 or ether[20:2] = 0x0021))'
    start_capture "$lan_peer" 'ip6 and udp dst port 41003'
    docker exec -d "$wan" sh -ec 'exec pppoe-server -F -I eth1 -L 198.51.100.1 -R 198.51.100.2 -N 4 -O /tmp/ac-options >/tmp/ac.log 2>&1'
    docker cp "$case_dir/../../wan/gateway-ns/pd_server.py" "$wan:/tmp/"
    docker exec -d "$wan" sh -ec '
        until ip -6 -o addr show dev ppp0 2>/dev/null | grep -q fe80; do sleep 0.2; done
        ip -6 route replace 2001:db8:1000::/56 dev ppp0
        exec python3 -u /tmp/pd_server.py ppp0 fe80::41 2001:db8:1000:: 56 02:00:00:00:01:02 >/tmp/pd.log 2>&1
    '
    docker exec -d "$wan" python3 /tmp/probe.py serve wan
    docker exec -d "$lan_peer" python3 /tmp/probe.py serve client
}

case_diagnostics() {
    docker exec "$router" ip -6 route
    docker exec "$router" ip -6 neigh
    docker exec "$wan" cat /tmp/ac.log /tmp/pppd.log /tmp/pd.log
    docker exec "$wan" tcpdump -ner /tmp/exchange.pcap | tail -20
    docker exec "$lan_peer" tcpdump -ner /tmp/exchange.pcap | tail -10
}

run_case() {
    docker exec "$router" timeout 60 sh -ec '
        until ip -6 route show | grep -q "default from 2001:db8:1000::/56 via fe80::41 dev wan0"; do sleep 0.5; done
        ip -d link show lan0 | grep "prog/xdp .*name xdp_lan_member"
        ip -d link show wan0 | grep "prog/xdp .*name xdp_wan_intro"
        if ip -6 neigh show to 2001:db8:1000:1::2 dev ld_sw.10 | grep -q lladdr; then
            echo "Client IPv6 neighbour already resolved before inbound probe" >&2
            exit 1
        fi
    '
    # Probe inbound first. A failed neighbour lookup must never put the AC MAC on the LAN.
    docker exec "$wan" python3 /tmp/probe.py send client
    docker exec "$lan_peer" python3 /tmp/probe.py send wan
    docker exec "$lan_peer" python3 /tmp/probe.py check-lan "$(docker exec "$router" cat /sys/class/net/ld_sw.10/address)"
    docker exec "$wan" python3 /tmp/probe.py check-wan
}

layout="$lab_root/topologies/pppoe/single-wan"
run_lab "$layout/topology.clab.yml" "$layout/landscape_init.toml" client "$case_dir/landscape_init.toml"
