# Shared PPPoE access concentrator for the single-WAN topology.
start_pppoe_ac() {
    docker exec "$wan" sh -ec '
        test -c /dev/ppp
        ip addr add 203.0.113.53/32 dev lo
        printf "lab * lab *\n" > /etc/ppp/pap-secrets
        chmod 600 /etc/ppp/pap-secrets
        printf "%s\n" require-pap refuse-chap refuse-mschap refuse-mschap-v2 refuse-eap nobsdcomp nodeflate "logfile /tmp/pppd.log" > /tmp/ac-options
    '
    docker exec -d "$wan" sh -ec 'exec pppoe-server -F -I "$1" -L 198.51.100.1 -R 198.51.100.2 -N 4 -O /tmp/ac-options >/tmp/ac.log 2>&1' sh "${1:-eth1}"
}

prepare_pppoe_xdp() {
    local node
    # veth needs a single-buffer MTU and an XDP receiver at the far end for redirect.
    "${CLANG:-clang}" -O2 -target bpf -x c -c -o peer.o - <<'BPF'
__attribute__((section("xdp"),used)) int receive(void *ctx) { return 2; }
BPF
    docker exec "$router" ip link set lan0 mtu 1500
    docker exec "$router" ip link set wan0 mtu 1500
    for node in "$lan_peer" "$wan"; do
        docker exec "$node" ip link set eth1 mtu 1500
        docker cp peer.o "$node:/tmp/"
        docker exec --privileged "$node" ip link set eth1 xdpdrv obj /tmp/peer.o sec xdp
    done
}
