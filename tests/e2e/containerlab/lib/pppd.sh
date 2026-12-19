# Shared external pppd setup for the single-WAN PPPoE topology.
start_pppoe_ac() {
    docker exec "$wan" sh -ec '
        test -c /dev/ppp
        ip addr add 203.0.113.53/32 dev lo
        printf "lab * lab *\n" > /etc/ppp/pap-secrets
        chmod 600 /etc/ppp/pap-secrets
        printf "%s\n" require-pap refuse-chap refuse-mschap refuse-mschap-v2 refuse-eap nobsdcomp nodeflate "logfile /tmp/pppd.log" > /tmp/ac-options
    '
    docker exec -d "$wan" sh -ec 'exec pppoe-server -F -I eth1 -L 198.51.100.1 -R 198.51.100.2 -N 4 -O /tmp/ac-options >/tmp/ac.log 2>&1'
}

# In pppd mode TC attaches to the PPP device, not its Ethernet parent.
ready() {
    router_api system/info/net_dev >/dev/null || return 1
    docker exec "$router" tc filter show dev lan0 ingress | grep -q tc_lan_member || return 1
    docker exec "$router" tc filter show dev pppoe ingress | grep -q tc_wan_ingress_
}
