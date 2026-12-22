source "$(dirname "${BASH_SOURCE[0]}")/pppoe.sh"

run_pppd_lab() {
    run_pppoe_lab --wan-mode pppd --pppd-iface pppoe --pppd-plugin pppoe \
        --pppoe-username lab --pppoe-password lab
}

# Read the case's upstream JSON on stdin and bind the DNS rule to the assigned ID.
configure_redial_dns() {
    router_api dns/upstreams --json @- | python3 -c '
import json, sys
upstream = json.load(sys.stdin)["data"]
print(json.dumps({
    "name": sys.argv[1],
    "index": 1,
    "enable": True,
    "upstream_id": upstream["id"],
    "source": [{"t": "config", "match_type": "domain", "value": "redial.example.org"}]
}))
' "$1" | router_api dns/rules --json @- >/dev/null
}

# In pppd mode TC attaches to the PPP device, not its Ethernet parent.
ready() {
    router_api system/info/net_dev >/dev/null || return 1
    docker exec "$router" tc filter show dev lan0 ingress | grep -q tc_lan_member || return 1
    docker exec "$router" tc filter show dev pppoe ingress | grep -q tc_wan_ingress_
}
