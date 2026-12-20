source "$(dirname "${BASH_SOURCE[0]}")/pppoe.sh"

# In pppd mode TC attaches to the PPP device, not its Ethernet parent.
ready() {
    router_api system/info/net_dev >/dev/null || return 1
    docker exec "$router" tc filter show dev lan0 ingress | grep -q tc_lan_member || return 1
    docker exec "$router" tc filter show dev pppoe ingress | grep -q tc_wan_ingress_
}
