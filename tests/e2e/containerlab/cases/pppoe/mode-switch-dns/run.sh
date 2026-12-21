#!/usr/bin/env bash
set -euo pipefail
case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
source "$lab_root/lib/pppd.sh"
case_name=pppoe/mode-switch-dns
case_image_target=pppoe-doh
scenario=switch
pool=legacy
dual=false
burst=false
for arg in "$@"; do
    case "$arg" in
        --burst) burst=true ;;
        --dual) dual=true ;;
        --redial) scenario=redial ;;
        --native-pool) pool=native ;;
        *) echo "Usage: $0 [--redial] [--native-pool] [--dual] [--burst]" >&2; exit 2 ;;
    esac
done

prepare_peers() {
    start_pppoe_ac
    local node
    for node in "$wan" "$router" "$lan_peer"; do
        docker cp "$case_dir/doh.py" "$node:/tmp/"
    done
    docker exec "$wan" sh -ec '
        cd /tmp
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
            -subj /CN=Lab-CA -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.crt
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -subj /CN=doh.example.org -keyout server.key -out server.csr
        printf "%s\n" subjectAltName=DNS:doh.example.org extendedKeyUsage=serverAuth > extensions
        openssl x509 -req -days 1 -in server.csr -CA ca.crt -CAkey ca.key \
            -CAcreateserial -extfile extensions -out server.crt
    '
    docker cp "$wan:/tmp/ca.crt" "$work/ca.crt"
    docker cp "$work/ca.crt" "$router:/tmp/"
    docker exec "$router" sh -ec 'cat /tmp/ca.crt >> /etc/ssl/certs/ca-certificates.crt'
    docker exec -d "$wan" sh -ec 'exec python3 -u /tmp/doh.py serve >/tmp/doh.log 2>&1'
    cp "$case_dir/landscape_init.toml" "$work/dns.toml"
    if "$dual"; then
        docker exec "$wan" ip addr add 203.0.113.54/32 dev lo
        sed -i 's/^ips = .*/ips = ["203.0.113.53", "203.0.113.54"]/' "$work/dns.toml"
    fi
    if [[ $pool == native ]]; then
        sed -i 's/use_experimental_pool = false/use_experimental_pool = true/' "$work/dns.toml"
    fi
}

case_diagnostics() {
    docker exec "$wan" cat /tmp/ac.log /tmp/pppd.log /tmp/doh.log
    docker exec "$router" ss -ntpo dport = :443
    docker logs "$router" 2>&1 | grep -Ei 'dns resolution failed|pppoe|upstream|certificate' | tail -25
}

switch_wan() {
    if [[ $scenario == redial ]]; then
        docker exec "$wan" sh -ec 'read -r pid < /run/ppp0.pid; kill -TERM "$pid"'
    else
        local id
        id=$(router_api services/wan-links | python3 -c 'import json,sys; link, = json.load(sys.stdin)["data"]; print(link["id"])')
        router_api "services/wan-links/$id" | python3 -c '
import json, sys
link = json.load(sys.stdin)["data"]
link["session"]["kind"] = dict(t="pppoe_native", username="lab", password="lab",
                    requested_mru=1492, redial_backoff_base_secs=1)
print(json.dumps(link))
' | router_api "services/wan-links/$id" -X PUT --json @- >/dev/null
    fi
}

check_route() {
    docker exec "$router" timeout 65 sh -ec '
        until ip -4 route get 203.0.113.53 mark 0x8000 2>/dev/null | grep -Fq "src $1 "; do sleep 0.2; done
        ip -4 route show default
        ip -4 route get 203.0.113.53 mark 0x8000
    ' sh "$1"
    # The route can appear just before native PPPoE has applied its TC programs.
    local ip attempt
    local ips=(203.0.113.53)
    if "$dual"; then ips+=(203.0.113.54); fi
    for ip in "${ips[@]}"; do
        for attempt in 1 2 3; do
            if docker exec "$router" python3 /tmp/doh.py fresh "$2-${ip##*.}" "$1" "$ip"; then
                break
            fi
            echo "Fresh DoH probe failed for $ip (attempt $attempt)" >&2
            if (( attempt == 3 )); then return 1; fi
            sleep 0.5
        done
    done
}

sample_query() {
    # During a stalled lookup, capture the old socket before a retry replaces it.
    docker exec "$lan_peer" python3 /tmp/doh.py "$@" &
    local query=$!
    sleep 0.4
    if kill -0 "$query" 2>/dev/null; then
        docker exec "$router" ss -ntpo dport = :443
    fi
    wait "$query"
}

run_case() {
    local burst_status=0
    local old=198.51.100.2 new=198.51.100.3 start i pid
    echo "Testing scenario=$scenario pool=$pool dual=$dual burst=$burst"
    pid=$(docker exec "$router" cat /tmp/landscape.pid)
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
    check_route "$old" control-a
    for i in 1 2 3; do
        docker exec "$lan_peer" python3 /tmp/doh.py lan "before$i" "$old"
    done
    docker exec "$wan" awk '/ before[123]\./ {if (seen[$2] && seen[$2] != $NF) ok=1; seen[$2]=$NF} END {exit !ok}' /tmp/doh.log ||
        { echo "No HTTP/2 reuse before switch" >&2; return 1; }
    docker exec "$router" ss -ntpo dport = :443
    if "$burst"; then
        docker exec "$lan_peer" python3 /tmp/doh.py burst "$old" before || burst_status=$?
    fi
    switch_wan
    check_route "$new" control-b
    # No LAN query has retried yet. FIN-WAIT sockets can outlive their owner.
    # Fail if Landscape still has a reusable connection on the old address.
    docker exec "$router" ss -ntpo dport = :443
    docker exec "$router" timeout 3 sh -ec '
        while true; do
            sockets=$(ss -Hntp state established src "$1" dport = :443)
            if ! printf "%s\n" "$sockets" | grep -Fq "pid=$2,"; then exit 0; fi
            sleep 0.1
        done
    ' sh "$old" "$pid" || {
        echo "FAIL: Landscape still owns an established DoH socket on $old" >&2
        return 1
    }
    echo "Released old DoH connections on $old before the first new LAN query"
    if "$burst"; then
        sample_query burst "$new" after || burst_status=$?
        docker exec "$router" ss -ntpo dport = :443
    fi
    start=$SECONDS
    i=0
    while (( SECONDS - start < 60 )); do
        ((++i))
        if sample_query lan "after$i" "$new"; then
            echo "Recovered at attempt=$i elapsed=$((SECONDS-start))s"
            docker exec "$lan_peer" python3 /tmp/doh.py lan confirm "$new"
            docker exec "$wan" grep -v " burst" /tmp/doh.log
            docker exec "$wan" awk -v ip="$new" -v name="after$i.redial.example.org." '
                $NF == name && index($5, "source=" ip ":") == 1 {ok=1}
                END {exit !ok}
            ' /tmp/doh.log
            docker exec "$router" ss -ntpo dport = :443
            docker exec "$router" sh -ec 'test "$(cat /tmp/landscape.pid)" = "$1" && kill -0 "$1"' sh "$pid"
            if (( burst_status != 0 )); then
                echo "FAIL: DNS recovered, but some burst queries failed" >&2
                for phase in before after; do
                    docker logs "$router" 2>&1 | grep -i "DNS resolution failed.*burst-$phase-" | tail -2 >&2 || true
                done
                return "$burst_status"
            fi
            echo "PASS: $case_name scenario=$scenario pool=$pool dual=$dual burst=$burst"
            return
        fi
        echo "Failed attempt=$i elapsed=$((SECONDS-start))s"
        docker exec "$router" ss -ntpo dport = :443
        sleep 1
    done
    check_route "$new" control-end
    echo "FAIL: no DNS recovery within 60s despite working fresh DoH" >&2
    return 1
}

layout="$lab_root/topologies/pppoe/single-wan"
run_lab "$layout/topology.clab.yml" "$layout/pppd.toml" client dns.toml
