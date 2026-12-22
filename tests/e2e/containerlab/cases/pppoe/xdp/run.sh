#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/capture.sh"
source "$lab_root/lib/pppoe.sh"
case_name=pppoe/xdp
case_image_target=pppoe-xdp
case_router_args=(--try-xdp)

prepare_peers() {
    local node
    prepare_pppoe_xdp
    docker exec "$router" ip link set wan0 address 02:00:00:00:01:01
    for node in "$lan_peer" "$wan"; do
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

configure_ipv6() {
    router_api services/lan-networks | python3 -c '
import json, sys
lan, = json.load(sys.stdin)["data"]
print(json.dumps({
    "lan_network_id": lan["id"],
    "enable": True,
    "config": {
        "mode": "slaac",
        "lifetime": 60,
        "prefix_groups": [{
            "group_id": "test6",
            "parent": {"t": "static", "base_prefix": "2001:db8:1000::", "parent_prefix_len": 56},
            "ra": {"pool_index": 1}
        }]
    }
}))
' | router_api services/lan_ipv6 --json @- >/dev/null
    router_api nat/static_mappings/v6 --json '{
        "name": "inbound-udp",
        "remark": "Exercise an inbound packet before the client sends any IPv6 traffic",
        "enable": true,
        "l4_protocols": [17],
        "port_config": {"mode": "ports", "ports": [41003]},
        "lan_target": {"t": "address", "ipv6": "2001:db8:1000:1::2"}
    }' >/dev/null
}

update_link() {
    local id=$1 field=$2 enabled=$3
    router_api "services/wan-links/$id" | python3 -c '
import json, sys
link = json.load(sys.stdin)["data"]
obj = link
*parents, key = sys.argv[1].split(".")
for field in parents:
    obj = obj[field]
obj[key] = json.loads(sys.argv[2])
print(json.dumps(link))
' "$field" "$enabled" | router_api "services/wan-links/$id" -X PUT --json @- >/dev/null
}

wait_sections() {
    local id=$1 session=$2 v4=$3 pd=$4 deadline=$((SECONDS + 15))
    until router_api services/wan-links/status | python3 -c '
import json, sys
status = json.load(sys.stdin)["data"][sys.argv[1]]
ok = status["session"]["t"] == sys.argv[2]
ok &= all(status[key]["t"] == sys.argv[3] for key in ("ipv4", "nat4"))
ok &= all(status[key]["t"] == sys.argv[4] for key in ("pd", "nat6"))
sys.exit(not ok)
' "$id" "$session" "$v4" "$pd"; do
        if (( SECONDS >= deadline )); then
            router_api services/wan-links/status >&2
            return 1
        fi
        sleep 0.25
    done
}

run_case() {
    configure_ipv6
    local id
    id=$(start_native_pppoe --pd | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["id"])')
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
    # Changing the default route or PD must not redial PPP or remove IPCP.
    update_link "$id" session.v4.model.default_router false
    docker exec "$router" timeout 10 sh -ec 'while ip -4 route show default dev wan0 | grep -q "^default"; do sleep 0.25; done'
    wait_sections "$id" running running running
    docker exec "$router" ip -4 addr show dev wan0 | grep -Fq "inet 198.51.100.2 "
    update_link "$id" session.v4.model.default_router true
    docker exec "$router" timeout 10 sh -ec 'until ip -4 route show default dev wan0 | grep -q "^default"; do sleep 0.25; done'
    update_link "$id" session.pd.enable false
    wait_sections "$id" running running stop
    docker exec "$lan_peer" python3 /tmp/probe.py send wan v4
    update_link "$id" session.pd.enable true
    wait_sections "$id" running running running
    docker exec "$lan_peer" python3 /tmp/probe.py send wan
    docker exec "$wan" python3 /tmp/probe.py check-wan
    # In PPP mode the legacy v4 switch controls dialing, even with PD selected.
    update_link "$id" session.v4.enable false
    wait_sections "$id" disabled stop stop
    docker exec "$router" timeout 10 sh -ec 'while ip -4 addr show dev wan0 | grep -q "inet 198.51.100.2 "; do sleep 0.25; done'
    echo "PASS: PPP session stopped with PD still selected"
}

run_pppoe_lab --wan-mode none
