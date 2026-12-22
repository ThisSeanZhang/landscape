#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/pppoe.sh"
case_name=pppoe/native-multi
case_image_target=pppoe
link_args=()
case_router_args=()
mode=${1:-}
case "$mode" in
    --xdp) case_router_args=(--try-xdp) ;;
    --vlan) link_args=(--vlan) ;;
    "") ;;
    *) exit 2 ;;
esac

prepare_peers() {
    if [[ "$mode" == --xdp ]]; then
        prepare_pppoe_xdp
    fi
    docker exec "$lan_peer" sh -ec '
        ip addr add 192.0.2.10/24 dev eth1
        ip addr add 192.0.2.11/24 dev eth1
        ip route add default via 192.0.2.1
    '
    if [[ "$mode" == --vlan ]]; then
        docker exec "$wan" ip link add link eth1 name eth1.41 type vlan id 41
        docker exec "$wan" ip link set eth1.41 up
        start_pppoe_ac eth1.41
    else
        start_pppoe_ac
    fi
    docker cp "$case_dir/../redial-udp/echo.py" "$wan:/tmp/"
    docker exec -d "$wan" python3 /tmp/echo.py
}

case_diagnostics() {
    docker exec "$router" ip -4 -o addr show dev wan0
    docker exec "$router" ip neigh show dev wan0
    docker exec "$wan" cat /tmp/ac.log /tmp/pppd.log
}

check_links() {
    local result addresses
    result=$(docker exec -i "$lan_peer" python3 - "$@" <"$case_dir/check.py")
    echo "Observed PPPoE addresses $result"
    read -r first second <<<"$result"
    addresses=$(docker exec "$router" ip -4 -o addr show dev wan0)
    [[ "$addresses" == *"inet $first "* && "$addresses" == *"inet $second "* ]]
    docker exec "$router" ip neigh show 198.51.100.1 dev wan0 | grep lladdr
}

end_session() {
    local dev
    dev=$(docker exec "$wan" ip -4 -o addr show | awk -v peer="$1/32" '$6 == peer {print $2}')
    [[ "$dev" =~ ^ppp[0-9]+$ ]]
    docker exec "$wan" sh -ec 'read -r pid < "/run/$1.pid"; kill -TERM "$pid"' sh "$dev"
}

start_sessions() {
    # Reuse the first session's carrier and VLAN, but let the API assign a new link ID and chain.
    start_native_pppoe "${link_args[@]}" | python3 -c '
import json, sys
first = json.load(sys.stdin)["data"]
session = first["session"]
session["v4"]["model"]["default_router"] = False
print(json.dumps({"name": "second", "attach_iface_name": first["attach_iface_name"],
                  "session": session, "vlan": first["vlan"], "nat": first["nat"]}))
' | router_api services/wan-links --json @- | python3 -c '
import json, sys
second = json.load(sys.stdin)["data"]
print(json.dumps({
    "flow_id": 7,
    "enable": True,
    "remark": "Use the second PPPoE session",
    "flow_match_rules": [{"mode": {"t": "ip", "ip": "192.0.2.11", "prefix_len": 32}}],
    "flow_targets": [{"target": {"t": "interface", "link_id": second["id"]}, "weight": 1}]
}))
' | router_api flow/rules --json @- >/dev/null
}

run_case() {
    local first second
    start_sessions
    check_links
    if [[ "$mode" == --xdp ]]; then
        docker exec "$router" ip -d link show wan0 | grep 'prog/xdp .*name xdp_wan_intro'
    fi
    end_session "$first"
    check_links "$first" "$second" 0
    end_session "$second"
    check_links "$first" "$second" 1
}

run_pppoe_lab --wan-mode none
