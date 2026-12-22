#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
case_name=dns/negative-cache
case_image_target=dns

case_diagnostics() {
    docker exec "$wan" cat /tmp/upstream.log
}

configure_dns() {
    local cache_path=system/config/edit/dns/cache
    router_api "$cache_path" | python3 -c '
import json, sys
current = json.load(sys.stdin)["data"]
current["cache"]["negative_ttl"] = 5
print(json.dumps({"expected_hash": current["hash"], "new_cache": current["cache"]}))
' | router_api "$cache_path" --json @- >/dev/null

    router_api dns/upstreams --json '{
        "remark": "WAN test DNS server",
        "mode": {"t": "plaintext"},
        "ips": ["198.51.100.1"],
        "port": 8053,
        "use_experimental_pool": true
    }' | python3 -c '
import json, sys
upstream = json.load(sys.stdin)["data"]
print(json.dumps({
    "name": "WAN test zone",
    "index": 1,
    "enable": True,
    "upstream_id": upstream["id"],
    "source": [{"t": "config", "match_type": "domain", "value": "cache.example.org"}]
}))
' | router_api dns/rules --json @- >/dev/null
}

run_case() {
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker cp "$case_dir/probe.py" "$wan:/tmp/probe.py"
    docker exec -d "$wan" sh -ec 'exec python3 -u /tmp/probe.py serve >/tmp/upstream.log 2>&1'
    configure_dns
    docker exec -i "$lan_peer" python3 - check < "$case_dir/probe.py"

    # The middle LAN query is a cache hit. Only the first and last reach the WAN.
    docker exec "$wan" cat /tmp/upstream.log > "$work/queries"
    diff -u <(printf '%s\n' alias.cache.example.org. target.cache.example.org. alias.cache.example.org. target.cache.example.org.) "$work/queries"
}

run_single_wan_lab
