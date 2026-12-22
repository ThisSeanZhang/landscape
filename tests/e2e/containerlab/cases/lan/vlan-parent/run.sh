#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/single-wan.sh"
case_name=lan/vlan-parent

prepare_peers() {
    for bridge in br-ext br-boot br-cpu br-zone br-free; do
        docker exec "$router" ip link add "$bridge" type bridge
    done
    docker exec "$router" ip link add trunk0 type dummy
    docker exec "$router" ip link set trunk0 up
}

case_diagnostics() {
    docker exec "$router" ip -d link show type vlan
}

bind_external_bridge() {
    local body
    printf -v body '{"name":"%s","mode":{"t":"interface","iface_name":"%s","create_bridge":false}}' "$1" "$2"
    router_api services/lan-networks --json "$body" >/dev/null
}

expect_error() {
    local path=$1 body=$2 status=$3 id=$4 method=${5:-POST} result
    result=$(router_api "$path" --no-fail -X "$method" --json "$body" -w '\n%{http_code}')
    if [[ ${result##*$'\n'} != "$status" || $result != *"\"$id\""* ]]; then
        echo "Expected $status $id for $path, got $result" >&2
        return 1
    fi
}

check_zone_adoption() {
    expect_error interfaces/zone '{"iface_name":"br-free","zone":"undefined"}' 409 iface.unmanaged
    router_api interfaces/all | python3 -c '
import json, sys
data = json.load(sys.stdin)["data"]
unmanaged = {row["status"]["iface_name"] for row in data["unmanaged"]}
assert {"br-free", "br-zone", "br-ext", "br-boot", "br-cpu"} <= unmanaged, unmanaged
trunk = next(row for row in data["managed"] if row["config"]["name"] == "trunk0")
assert trunk["status"] is not None, trunk
assert trunk["config"]["lifecycle"] == "external" and trunk["config"]["zone_type"] == "undefined", trunk
'
    local request='{"zone":"lan","lifecycle":"external"}' version
    router_api interfaces/manage/br-zone --json "$request"
    version=$(router_api interfaces/all | python3 -c '
import json, sys
configs = {row["config"]["name"]: row["config"] for row in json.load(sys.stdin)["data"]["managed"]}
assert "br-zone" in configs, "Explicit adoption did not persist the direct LAN interface"
assert configs["br-zone"]["zone_type"] == "lan"
print(configs["br-zone"]["update_at"])
')
    router_api interfaces/manage/br-zone --json "$request"
    router_api interfaces/all | python3 -c '
import json, sys
config = next(row["config"] for row in json.load(sys.stdin)["data"]["managed"] if row["config"]["name"] == "br-zone")
assert config["zone_type"] == "lan" and config["update_at"] == float(sys.argv[1]), config
' "$version"
    expect_error interfaces/zone '{"iface_name":"br-zone","zone":"undefined"}' 409 lan_network.iface_in_use
}

run_case() {
    # Direct LAN bindings must leave the bridges unmanaged until explicit adoption.
    bind_external_bridge "External" br-ext
    bind_external_bridge "Boot property" br-boot
    bind_external_bridge "CPU property" br-cpu
    bind_external_bridge "Zone property" br-zone
    check_zone_adoption
    expect_error interfaces/vlan '{"parent_iface_name":"wan0","vlan_id":41}' 409 iface.vlan_parent_zone
    expect_error interfaces/vlan '{"parent_iface_name":"lan0","vlan_id":10}' 409 lan_network.vid_in_use
    # Only Landscape's managed LAN bridge is exempt from the controller check.
    docker exec "$router" ip link add br-test type bridge
    docker exec "$router" ip link set trunk0 master br-test
    expect_error interfaces/vlan '{"parent_iface_name":"trunk0","vlan_id":42}' 409 iface.vlan_parent_zone
    docker exec "$router" ip link set trunk0 nomaster
    docker exec "$router" ip link del br-test
    docker exec "$router" ip link set trunk0 down
    router_api interfaces/vlan --json '{"parent_iface_name":"trunk0","vlan_id":90}'
    docker exec "$router" ip -br link show trunk0 | grep -w DOWN
    docker exec "$router" ip -br link show trunk0.90 | grep -w DOWN
    docker exec "$router" ip link set trunk0 up
    router_api interfaces/trunk0.90/status/true -X POST
    docker exec "$router" ip -br link show trunk0.90 | grep -w UP
    router_api interfaces/vlan/trunk0.90 -X DELETE
    local name
    for name in wan0.41 lan0.10 trunk0.42; do
        if docker exec "$router" ip link show "$name" 2>/dev/null; then
            echo "Rejected request left a VLAN on $name" >&2
            exit 1
        fi
    done
    router_api interfaces/vlan --json '{"parent_iface_name":"lan0","vlan_id":41}'
    expect_error interfaces/zone '{"iface_name":"lan0","zone":"undefined"}' 409 lan_network.iface_in_use
    docker exec "$router" ip -br link show lan0.41 | grep -w UP
    docker exec "$router" ip link del lan0.41
    # A different device has taken the name: deleting the stored VLAN must not delete it.
    docker exec "$router" ip link add link lan0 name lan0.41 type vlan id 43
    expect_error interfaces/vlan/lan0.41 '{}' 422 iface.not_a_vlan DELETE
    docker exec "$router" ip -d link show lan0.41 | grep -q 'vlan protocol 802.1Q id 43 '
    docker exec "$router" ip link del lan0.41
    router_api interfaces/lan0.41/create_dev -X POST
    docker exec "$router" ip -br link show lan0.41 | grep -w UP
    docker exec "$router" ip -d link show lan0.41 | grep -q 'vlan protocol 802.1Q id 41 '

    router_api interfaces/vlan --json '{"parent_iface_name":"trunk0","vlan_id":41,"name":"uplink"}'
    router_api interfaces/vlan --json '{"parent_iface_name":"trunk0","vlan_id":85,"name":"office"}'
    router_api interfaces/zone --json '{"iface_name":"uplink","zone":"wan"}'
    router_api interfaces/zone --json '{"iface_name":"office","zone":"lan"}'
    router_api interfaces/zone --json '{"iface_name":"trunk0","zone":"lan"}'
    expect_error interfaces/zone '{"iface_name":"trunk0","zone":"wan"}' 409 iface.has_vlan_children
    router_api interfaces/zone --json '{"iface_name":"trunk0","zone":"undefined"}'
    expect_error services/wan-links '{"attach_iface_name":"uplink","session":{},"vlan":{"t":"single","vid":22}}' 422 wan_link.vlan.nested
    router_api interfaces/all | python3 -c '
import json, sys
rows = {row["config"]["name"]: row for row in json.load(sys.stdin)["data"]["managed"]}
for name, zone in [("lan0.41","undefined"), ("trunk0","undefined"), ("uplink","wan"), ("office","lan")]:
    assert rows[name]["config"]["zone_type"] == zone, rows[name]
    assert rows[name]["status"] is not None, name
for name in ["wan0.41", "lan0.10", "trunk0.42"]:
    assert name not in rows, name
'
    docker exec "$router" ip -br link show uplink | grep -w UP
    docker exec "$router" ip -d link show uplink | grep -q 'vlan protocol 802.1Q id 41 '
    docker exec "$router" ip -d link show office | grep -q 'vlan protocol 802.1Q id 85 '
    router_api interfaces/zone --json '{"iface_name":"office","zone":"undefined"}'
    router_api interfaces/vlan/office -X DELETE
    expect_error interfaces/zone '{"iface_name":"trunk0","zone":"wan"}' 409 iface.has_vlan_children
    router_api interfaces/zone --json '{"iface_name":"uplink","zone":"undefined"}'
    router_api interfaces/vlan/uplink -X DELETE
    docker exec "$router" ip link add link trunk0 name external type vlan id 81
    expect_error interfaces/bridge/external '{}' 409 iface.unmanaged DELETE
    expect_error interfaces/zone '{"iface_name":"trunk0","zone":"wan"}' 409 iface.has_vlan_children
    docker exec "$router" ip link del external
    router_api interfaces/zone --json '{"iface_name":"trunk0","zone":"wan"}'
    # Property edits now require prior explicit adoption.
    for name in br-ext br-boot br-cpu; do
        router_api "interfaces/manage/$name" --json '{"zone":"lan","lifecycle":"external"}'
    done
    router_api interfaces/br-boot/boot/true -X POST
    router_api interfaces/br-cpu/cpu_balance --json 'null'
    router_api interfaces/all | python3 -c '
import json, sys
rows = {row["config"]["name"]: row for row in json.load(sys.stdin)["data"]["managed"]}
assert rows["trunk0"]["config"]["zone_type"] == "wan"
for name in ["br-ext", "br-boot", "br-cpu"]:
    assert rows[name]["config"]["zone_type"] == "lan", rows[name]
assert rows["br-boot"]["config"]["enable_in_boot"]
assert not {"uplink", "office"}.intersection(rows)
'
    echo "PASS: LAN and unassigned parents can host VLAN interfaces, WAN parents cannot"
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1
    bash "$lab_root/lib/check-forward.sh" "$lan_peer" "$wan"
}

run_single_wan_lab --external-iface trunk0
