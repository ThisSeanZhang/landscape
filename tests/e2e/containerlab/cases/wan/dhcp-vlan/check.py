"""Verify native eBPF VLAN 41 + WAN DHCPv4 client DORA, gateway ARP, LAN->WAN NAT, and unicast T1 renew."""

import json
import subprocess
import sys
import time

router, client, wan, api_script = sys.argv[1:]
gateway = "198.51.100.1"
pool_ips = {f"198.51.100.{i}" for i in range(50, 61)}


def command(*args, body=None):
    result = subprocess.run(args, input=body, text=True, capture_output=True, timeout=15)
    if result.returncode:
        raise RuntimeError(f"{args}: {result.stderr.strip()} {result.stdout.strip()}")
    return result.stdout.strip()


def peer(node, *args):
    return command("docker", "exec", node, *args)


def api(path, update=None, method="PUT"):
    args = ["bash", api_script, router, f"services/{path}"]
    if method == "DELETE":
        command(*args, "-X", method)
        return
    if update is None:
        return json.loads(command(*args))["data"]
    return json.loads(command(*args, "-X", method, "--json", "@-", body=json.dumps(update)))["data"]


def wait_for(description, predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while True:
        val = predicate()
        if val:
            return val
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Timed out waiting for {description}")
        time.sleep(0.5)


def wan0_ipv4s():
    devices = json.loads(peer(router, "ip", "-j", "-4", "address", "show", "dev", "wan0"))
    return [addr["local"] for dev in devices for addr in dev["addr_info"]]


def dnsmasq_log():
    return peer(wan, "sh", "-c", "cat /tmp/dnsmasq.log 2>/dev/null || true")


def dnsmasq_ack_count():
    return sum(1 for line in dnsmasq_log().splitlines() if "DHCPACK(eth1.41)" in line)


def check_lan_to_wan_http():
    out = peer(client, "curl", "-fsS", "--max-time", "3", f"http://{gateway}:8080/")
    assert "Directory listing" in out or "html" in out.lower(), f"unexpected HTTP response: {out[:120]}"


# 1. Switch wan0 to native VLAN 41 + DHCPv4 client mode via the router API.
link, = api("wan-links")
path = f"wan-links/{link['id']}"
config = api(path)
config["vlan"] = {"t": "single", "vid": 41}
config["v4"] = {
    "enable": True,
    "model": {
        "t": "dhcp_client",
        "hostname": "landscape-vlan-e2e",
        "default_router": True,
        "custome_opts": [],
    },
}
api(path, config)
print("Switched wan0 to native VLAN 41 + dhcp_client mode", flush=True)

# 2. Confirm no kernel VLAN device wan0.41 was created on the router.
links = json.loads(peer(router, "ip", "-j", "link", "show"))
link_names = {dev["ifname"] for dev in links}
assert "wan0.41" not in link_names, f"unexpected kernel VLAN device wan0.41: {link_names}"

# 3. Wait for DORA over VLAN 41 to complete and assign a lease from dnsmasq's pool.
leased_ip = wait_for(
    "wan0 VLAN 41 DHCPv4 lease from dnsmasq pool",
    lambda: next((ip for ip in wan0_ipv4s() if ip in pool_ips), None),
    timeout=25,
)
print(f"PASS initial VLAN 41 DORA lease acquired: {leased_ip}", flush=True)

# 4. Verify dnsmasq recorded the lease and LAN -> WAN HTTP works via NAT over VLAN 41.
leases = peer(wan, "cat", "/tmp/dnsmasq.leases")
assert leased_ip in leases, f"leased IP {leased_ip} missing from dnsmasq.leases: {leases}"


def try_http():
    try:
        check_lan_to_wan_http()
        return True
    except Exception:
        return False


wait_for("LAN -> WAN HTTP connectivity over VLAN 41", try_http, timeout=15)
print("PASS LAN -> WAN NAT forwarding works over native VLAN 41", flush=True)

# 5. Wait for unicast T1 renew (explicit T1=8s) to produce a second DHCPACK on eth1.41.
initial_acks = dnsmasq_ack_count()
assert initial_acks >= 1, f"expected at least 1 DHCPACK(eth1.41), log:\n{dnsmasq_log()}"
wait_for(
    "unicast DHCPv4 T1 renew DHCPACK over VLAN 41",
    lambda: dnsmasq_ack_count() > initial_acks,
    timeout=18,
)
assert leased_ip in wan0_ipv4s(), f"lease {leased_ip} lost after renew: {wan0_ipv4s()}"
check_lan_to_wan_http()
print(
    f"PASS unicast T1 renew succeeded over VLAN 41 (DHCPACK count: {initial_acks} -> {dnsmasq_ack_count()})",
    flush=True,
)

# 6. Inspect WAN eth1 capture to confirm 802.1Q VLAN 41 on ARP, DHCP, and HTTP traffic.
pcap = peer(wan, "tcpdump", "-nn", "-e", "-r", "/tmp/exchange.pcap")
vlan_lines = [line for line in pcap.splitlines() if "vlan 41" in line]
assert any("ARP" in line for line in vlan_lines), "No VLAN 41 ARP frames captured on WAN eth1"
assert any("BOOTP/DHCP" in line or ".67" in line or ".68" in line for line in vlan_lines), (
    "No VLAN 41 DHCP frames captured on WAN eth1"
)
assert any(".8080" in line for line in vlan_lines), "No VLAN 41 HTTP frames captured on WAN eth1"
print(f"PASS wire capture confirmed VLAN 41 on ARP, DHCP, and HTTP ({len(vlan_lines)} tagged frames)", flush=True)

# Keep the working default link up while adding another DHCP client on wan0.
second = api(
    "wan-links",
    {
        "name": "qinq-secondary",
        "attach_iface_name": "wan0",
        "kind": {"t": "ethernet"},
        "vlan": {"t": "qinq", "s_vid": 100, "c_vid": 41},
        "v4": {"enable": True, "model": {**config["v4"]["model"], "default_router": False}},
    },
    method="POST",
)
assert second["link_chain_id"] != link["link_chain_id"]
second_ip = wait_for(
    "QinQ 100/41 lease alongside VLAN 41",
    lambda: next((ip for ip in wan0_ipv4s() if ip.startswith("203.0.113.")), None),
    timeout=25,
)


def wan_addresses():
    return {
        entry["info"]["iface_ip"]
        for entry in api("routing/status")["ipv4_lan"]
        if entry["info"]["iface_name"] == "wan0"
    }


wait_for("both WAN routes", lambda: wan_addresses() == {leased_ip, second_ip})
assert second_ip in peer(wan, "cat", "/tmp/qinq.leases")
ack_count = dnsmasq_ack_count()
wait_for("VLAN 41 renewal while QinQ is active", lambda: dnsmasq_ack_count() > ack_count)
assert wan_addresses() == {leased_ip, second_ip}
check_lan_to_wan_http()
api(f"wan-links/{second['id']}", method="DELETE")
wait_for(
    "withdraw only the QinQ address and route",
    lambda: second_ip not in wan0_ipv4s() and wan_addresses() == {leased_ip},
)
assert leased_ip in wan0_ipv4s()
check_lan_to_wan_http()
print("PASS independent VLAN 41 and QinQ 100/41 DHCP clients and route teardown", flush=True)
