# Add a routed tagged LAN on the trunk, with a /24 and DHCP pool derived from its VID.
add_tagged_lan() {
    local vid=$1 trunk=$2 body id
    printf -v body '{"name":"LAN %s","enable_routing":true,"mode":{"t":"vlan_filtering","vid":%s}}' "$vid" "$vid"
    id=$(router_api services/lan-networks --json "$body" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["id"])')
    router_api "services/lan-networks/$id/members/$trunk" -X PUT --json '{"tagged":true}' >/dev/null
    router_api services/dhcp_v4 --json @- >/dev/null <<EOF
{
    "lan_network_id": "$id",
    "enable": true,
    "config": {
        "server_ip_addr": "10.0.$vid.1", "network_mask": 24,
        "ip_range_start": "10.0.$vid.100", "ip_range_end": "10.0.$vid.150",
        "address_lease_time": 600
    }
}
EOF
}
