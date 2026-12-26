#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
case_name=wan/portal
case_image_target=wan-portal
layout="$lab_root/topologies/$case_name"

prepare_peers() {
    local deadline=$((SECONDS + 30))
    portal="clab-$LANDSCAPE_LAB_NAME-portal"
    # Share fresh mock credentials only with this run's AC and test driver.
    LANDSCAPE_LAB_PORTAL_USER=$(cat /proc/sys/kernel/random/uuid)
    LANDSCAPE_LAB_PORTAL_PASSWORD=$(cat /proc/sys/kernel/random/uuid)
    export LANDSCAPE_LAB_PORTAL_USER LANDSCAPE_LAB_PORTAL_PASSWORD

    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1

    docker exec "$wan" ip addr add 203.0.113.2/24 dev eth1
    docker exec "$wan" ip route add default via 203.0.113.1
    docker cp "$case_dir/wan_server.py" "$wan:/tmp/wan_server.py"
    docker exec -d "$wan" python3 -u /tmp/wan_server.py

    docker exec "$portal" ip addr add 198.51.100.1/24 dev eth1
    docker exec "$portal" ip addr add 203.0.113.1/24 dev eth2
    docker exec "$portal" sh -ec 'echo 1 >/proc/sys/net/ipv4/ip_forward'
    docker exec "$portal" dnsmasq \
        --bind-interfaces \
        --interface=eth1 \
        --dhcp-range=198.51.100.50,198.51.100.60,255.255.255.0,2m \
        --dhcp-option=option:router,198.51.100.1 \
        --dhcp-option=option:dns-server,198.51.100.1 \
        --no-resolv \
        --address=/portal.test/198.51.100.1 \
        --address=/probe.test/203.0.113.2 \
        --log-facility=/tmp/dnsmasq.log
    docker cp "$case_dir/portal_ac.py" "$portal:/tmp/portal_ac.py"
    docker exec -d -e LANDSCAPE_LAB_PORTAL_USER -e LANDSCAPE_LAB_PORTAL_PASSWORD \
        "$portal" sh -ec 'exec python3 -u /tmp/portal_ac.py >/tmp/portal_ac.log 2>&1'

    until docker exec "$portal" curl --noproxy '*' -fsS http://127.0.0.1:8090/admin/state >/dev/null 2>&1; do
        if (( SECONDS >= deadline )); then
            echo "Portal AC did not become ready" >&2
            docker exec "$portal" cat /tmp/portal_ac.log >&2 || true
            return 1
        fi
        sleep 0.5
    done
}

case_diagnostics() {
    local portal="clab-${LANDSCAPE_LAB_NAME}-portal"
    docker exec "$portal" nft list ruleset || true
    docker exec "$portal" cat /tmp/portal_ac.log || true
    docker exec "$portal" cat /tmp/dnsmasq.log || true
    docker exec "$router" ip -4 addr show dev wan0 || true
    docker exec "$router" ip -4 route show || true
    router_api services/wan-links/status || true
}

run_case() {
    python3 -I "$case_dir/check.py" "$router" "$lan_peer" "$portal" "$lab_root/lib/router-api.sh"
}

run_lab_with_config "$layout/topology.clab.yml" client generate_init_config \
    --disable firewall,time --wan-iface wan0 --wan-mode dhcp \
    --lan-name Home --lan-vid 10 --lan-member lan0 --lan-ip 192.0.2.1/24 \
    --lan-dhcp-range 192.0.2.100-192.0.2.150 --lan-dhcp-lease 600
