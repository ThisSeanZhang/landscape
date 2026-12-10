#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
case_name=wan/shaper

prepare_peers() {
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
}

case_diagnostics() {
    docker exec "$router" tc -s qdisc show dev wan0 || true
    docker exec "$router" tc class show dev wan0 || true
    docker exec "$router" tc filter show dev wan0 || true
}

run_case() {
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$wan" "$lab_root/lib/router-api.sh"
}

run_single_wan_lab
