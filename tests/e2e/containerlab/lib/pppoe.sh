run_pppoe_lab() {
    local layout="$lab_root/topologies/pppoe/single-wan"
    run_lab_with_config "$layout/topology.clab.yml" client generate_init_config \
        --disable firewall,time,mss-clamp --wan-iface wan0 \
        --lan-name Home --lan-vid 10 --lan-member lan0 --lan-ip 192.0.2.1/24 \
        --lan-dhcp-range 192.0.2.100-192.0.2.150 --lan-dhcp-lease 600 "$@"
}

# Start from --wan-mode none so the first discovery uses the requested VLAN,
# PD settings and one-second redial backoff. Return the saved link for multi-dial.
start_native_pppoe() {
    local id
    id=$(router_api services/wan-links | python3 -c 'import json, sys; link, = json.load(sys.stdin)["data"]; print(link["id"])')
    router_api "services/wan-links/$id" | python3 -c '
import json, sys
link = json.load(sys.stdin)["data"]
session = link["session"]
session["kind"] = dict(t="pppoe_native", username="lab", password="lab",
                       requested_mru=1492, redial_backoff_base_secs=1)
session["v4"] = {"enable": True, "model": {"t": "ipcp", "default_router": True}}
if sys.argv[1] == "--vlan":
    link["vlan"] = {"t": "single", "vid": 41}
elif sys.argv[1] == "--pd":
    session["pd"] = dict(enable=True, default_router=True, mac="02:00:00:00:01:01", expected_pd_len=56)
elif sys.argv[1]:
    sys.exit("Unexpected PPPoE option: " + sys.argv[1])
print(json.dumps(link))
' "${1:-}" | router_api "services/wan-links/$id" -X PUT --json @-
}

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
