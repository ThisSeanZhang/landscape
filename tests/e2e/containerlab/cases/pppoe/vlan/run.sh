#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/capture.sh"
case_name=pppoe/vlan
case_image_target=pppoe
redial_dir="$case_dir/../redial-udp"

prepare_peers() {
    docker exec "$wan" sh -ec '
        test -c /dev/ppp
        ip link add link eth1 name eth1.41 type vlan id 41
        ip link set eth1.41 up
        printf "lab * lab *\n" > /etc/ppp/pap-secrets
        chmod 600 /etc/ppp/pap-secrets
        printf "%s\n" require-pap refuse-chap refuse-mschap refuse-mschap-v2 refuse-eap nobsdcomp nodeflate "logfile /tmp/pppd.log" > /tmp/ac-options
    '
    start_capture "$wan" 'vlan 41 and (ether proto 0x8863 or ether proto 0x8864)'
    docker exec -d "$wan" sh -ec 'exec pppoe-server -F -I eth1.41 -L 198.51.100.1 -R 198.51.100.2 -N 4 -O /tmp/ac-options >/tmp/ac.log 2>&1'
    docker cp "$redial_dir/echo.py" "$wan:/tmp/"
    docker exec -d "$wan" python3 /tmp/echo.py
}

case_diagnostics() {
    docker exec "$wan" sh -c 'cat /tmp/ac.log /tmp/pppd.log 2>/dev/null || true'
    docker exec "$wan" tcpdump -nn -e -c 60 -r /tmp/exchange.pcap || true
    docker exec "$wan" ip -br address || true
    docker exec "$router" ip -br link || true
}

run_case() {
    # Verify native eBPF VLAN is used without creating a kernel wan0.41 netdev.
    if docker exec "$router" ip link show wan0.41 >/dev/null 2>&1; then
        echo "FAIL: unexpected kernel VLAN netdev wan0.41 exists on router" >&2
        return 1
    fi

    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
    docker cp "$redial_dir/client.py" "$lan_peer:/tmp/"
    docker exec "$lan_peer" python3 /tmp/client.py &
    local probe=$!
    docker exec "$lan_peer" timeout 65 sh -ec 'until test -f /tmp/first-reply; do sleep 0.2; done'
    docker exec "$wan" sh -ec 'read -r pid < /run/ppp0.pid; kill -TERM "$pid"'
    wait "$probe"
    docker exec "$wan" tcpdump -nn -e -r /tmp/exchange.pcap > "$work/exchange.log"
    python3 - "$work/exchange.log" <<'PY'
from pathlib import Path
import re
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
vlan_lines = [l for l in lines if "vlan 41" in l]
if not vlan_lines:
    sys.exit("No VLAN 41 frames captured on WAN eth1")

events = []
for l in vlan_lines:
    m = re.search(r'PPPoE (PADS|PADT) \[ses (0x[0-9a-fA-F]+)\]', l)
    if m:
        events.append((m.group(1), m.group(2)))

ses_frames = sum(1 for l in vlan_lines if "PPPoE  [ses " in l)
if ses_frames == 0:
    sys.exit("No VLAN 41 PPPoE session (0x8864) frames captured on WAN eth1")

for i, (kind, first) in enumerate(events):
    if kind == "PADT" and ("PADS", first) in events[:i]:
        if any(k == "PADS" and sid != first for k, sid in events[i + 1:]):
            print(
                f"PASS: native VLAN 41 PPPoE confirmed session replacement {events} "
                f"and {ses_frames} tagged session frames"
            )
            break
else:
    sys.exit(f"Missing VLAN 41 initial PADS, matching PADT and new PADS: {events}")
PY
}

layout="$lab_root/topologies/pppoe/single-wan"
run_lab "$layout/topology.clab.yml" "$case_dir/landscape_init.toml" client
