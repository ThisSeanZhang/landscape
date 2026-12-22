#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
case_name=lan/ipv6
case_image_target=dns

case_diagnostics() {
    docker exec "$lan_peer" ip -6 route
    router_api services/lan_devices
}

configure_ipv6() {
    router_api dns/redirects --json '{
        "remark": "IPv6 resolver on the SVI",
        "enable": true,
        "match_rules": [{"t": "config", "match_type": "domain", "value": "v6.example.org"}],
        "result_info": ["2001:db8:10::53"],
        "apply_flows": [0]
    }' >/dev/null

    # The CLI assigns a fresh LAN ID for each run.
    router_api services/lan-networks | python3 -c '
import json, sys
networks = json.load(sys.stdin)["data"]
lan, = [n for n in networks if n["mode"]["t"] == "vlan_filtering" and n["mode"]["vid"] == 10]
print(json.dumps({
    "lan_network_id": lan["id"],
    "enable": True,
    "config": {
        "mode": "slaac",
        "lifetime": 60,
        "prefix_groups": [{
            "group_id": "lan10",
            "parent": {"t": "static", "base_prefix": "2001:db8:10::", "parent_prefix_len": 56},
            "ra": {"pool_index": 1}
        }]
    }
}))
' | router_api services/lan_ipv6 --json @- >/dev/null
}

run_case() {
    local addr
    configure_ipv6
    addr=$(docker exec "$router" timeout 30 sh -ec '
        until ip -6 -o addr show dev ld_sw.10 scope global | grep -v tentative | grep -q "2001:db8:10:"; do sleep 0.5; done
        ip -6 -o addr show dev ld_sw.10 scope global' | awk '{print $4}' | cut -d/ -f1)
    # Reconnect to solicit an RA from the running service.
    docker exec "$lan_peer" ip link set eth1 down
    docker exec "$lan_peer" ip link set eth1 up
    docker exec -i "$lan_peer" python3 - "$addr" <<'PY'
import ipaddress
import json
import socket
import subprocess
import sys
import time
from dnslib import DNSRecord

def ip(*args):
    return json.loads(subprocess.check_output(["ip", "-6", "-j", *args]))

deadline = time.monotonic() + 35
while time.monotonic() < deadline:
    addresses = ip("addr", "show", "dev", "eth1")[0]["addr_info"]
    hosts = [a["local"] for a in addresses if not a.get("tentative")
             and ipaddress.ip_address(a["local"]) in ipaddress.ip_network("2001:db8:10:1::/64")]
    routes = ip("route", "show", "default", "dev", "eth1")
    if hosts and any(r.get("protocol") == "ra" for r in routes):
        break
    time.sleep(0.5)
else:
    sys.exit(f"Missing SLAAC address or default route: {addresses} {routes}")
q = DNSRecord.question("v6.example.org", "AAAA")
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.connect((sys.argv[1], 53))
    sock.send(q.pack())
    answer = DNSRecord.parse(sock.recv(4096))
assert answer.header.id == q.header.id and [str(r.rdata) for r in answer.rr] == ["2001:db8:10::53"], answer
print(f"PASS SLAAC {hosts}, RA default route and DNS over IPv6 via {sys.argv[1]}")
PY
}

run_single_wan_lab
