#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/pppd.sh"
case_name=pppoe/pppd-default-route
case_image_target=pppoe-dns
reproduce=false
scenario=redial
for arg in "$@"; do
    case "$arg" in
        --reproduce) reproduce=true ;;
        --address-cycle|--drop-default) scenario=${arg#--} ;;
        *) echo "Usage: $0 [--reproduce] [--address-cycle|--drop-default]" >&2; exit 2 ;;
    esac
done

prepare_peers() {
    local node
    for node in "$wan" "$router" "$lan_peer"; do
        docker cp "$case_dir/probe.py" "$node:/tmp/"
    done
    start_pppoe_ac
    docker exec -d "$wan" sh -ec 'exec python3 /tmp/probe.py serve >/tmp/upstream.log 2>&1'
}

case_diagnostics() {
    docker exec "$wan" cat /tmp/ac.log /tmp/pppd.log /tmp/upstream.log
    docker exec "$router" ip -4 rule
    docker exec "$router" tc filter show dev pppoe ingress
    docker logs "$router" 2>&1 | grep -E 'PPPD|pppd|default ipv4|wan index|DNS resolution failed' | tail -40
}

wait_ppp() {
    docker exec "$router" timeout 75 sh -ec '
        until ip -4 -o addr show dev pppoe 2>/dev/null | grep -Fq "inet $1 peer 198.51.100.1/32"; do sleep 0.25; done
        cat /sys/class/net/pppoe/ifindex
    ' sh "$1"
}

check_healthy() {
    local limit=${2:-10}
    docker exec "$router" timeout "$limit" sh -ec '
        until ip -4 route show default dev pppoe | grep -q "^default"; do sleep 0.5; done
    ' || {
        echo "FAIL: missing kernel IPv4 default via pppoe after ${limit}s" >&2
        docker exec "$router" python3 /tmp/probe.py routes failure >&2 || true
        docker exec "$lan_peer" python3 /tmp/probe.py dns failure >&2 || true
        return 1
    }
    docker exec "$router" python3 /tmp/probe.py routes "$1"
    docker exec "$lan_peer" python3 /tmp/probe.py dns "$1"
}

run_case() {
    local before after expected limit=10
    configure_redial_dns "PPPd redial" <<'JSON'
{
    "remark": "Beyond the IPCP peer route",
    "mode": {"t": "plaintext"},
    "ips": ["203.0.113.53"],
    "port": 8053,
    "use_experimental_pool": true
}
JSON
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
    before=$(wait_ppp 198.51.100.2)
    echo "Initial pppoe ifindex=$before"
    docker exec "$lan_peer" python3 /tmp/probe.py echo 198.51.100.2
    check_healthy 198.51.100.2

    if [[ $scenario == drop-default ]]; then
        # Model a kernel flush that happens entirely between address polls.
        expected=198.51.100.2
        limit=35
        docker exec "$router" ip -4 route del default dev pppoe
        after=$(wait_ppp "$expected")
        [[ $before == "$after" ]] || { echo "Unexpected PPP device replacement" >&2; return 1; }
    elif [[ $scenario == address-cycle ]]; then
        # Exercise loss of the last address without replacing the net_device.
        expected=198.51.100.2
        docker exec "$router" sh -ec '
            ip -4 addr del 198.51.100.2 peer 198.51.100.1/32 dev pppoe
            sleep 3
            ip -4 addr add 198.51.100.2 peer 198.51.100.1/32 dev pppoe
        '
        after=$(wait_ppp "$expected")
        [[ $before == "$after" ]] || { echo "Unexpected PPP device replacement" >&2; return 1; }
    else
        # Terminate only the access concentrator's session. Keep Landscape running.
        expected=198.51.100.3
        docker exec "$wan" sh -ec 'read -r pid < /run/ppp0.pid; kill -TERM "$pid"'
        after=$(wait_ppp "$expected")
        [[ $before != "$after" ]] || { echo "Expected a replacement PPP device" >&2; return 1; }
    fi
    echo "Restored PPP address $expected on pppoe ifindex=$after"
    if "$reproduce"; then
        # Allow at least one full kernel route reconciliation interval.
        sleep 35
    fi
    docker exec "$lan_peer" python3 /tmp/probe.py echo "$expected"
    if "$reproduce"; then
        if [[ -n $(docker exec "$router" ip -4 route show default) ]]; then
            echo "Bug not reproduced: a default route is present" >&2
            return 1
        fi
        docker exec "$router" python3 /tmp/probe.py routes failure
        docker exec "$lan_peer" python3 /tmp/probe.py dns failure
        echo "Reinstalling only the kernel default for the recovery control"
        docker exec "$router" ip route replace default nexthop dev pppoe weight 1
    fi
    check_healthy "$expected" "$limit"
    echo "PASS: $case_name (reproduce=$reproduce, scenario=$scenario)"
}

run_pppd_lab
