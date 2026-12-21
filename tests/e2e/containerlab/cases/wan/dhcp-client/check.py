"""Verify WAN DHCPv4 client DORA acquisition, unicast T1 renew, and LAN->WAN NAT via dnsmasq."""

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


def api(path, update=None):
    args = ["bash", api_script, router, f"services/{path}"]
    if update is None:
        return json.loads(command(*args))["data"]
    return json.loads(command(*args, "-X", "PUT", "--json", "@-", body=json.dumps(update)))["data"]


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
    return sum(1 for line in dnsmasq_log().splitlines() if "DHCPACK(eth1)" in line)


def check_lan_to_wan_http():
    out = peer(client, "curl", "-fsS", "--max-time", "3", f"http://{gateway}:8080/")
    assert "Directory listing" in out or "html" in out.lower(), f"unexpected HTTP response: {out[:120]}"


# 1. Switch wan0 from static to DHCPv4 client mode via the router API.
link, = api("wan-links")
path = f"wan-links/{link['id']}"
config = api(path)
config["session"]["v4"] = {
    "enable": True,
    "model": {
        "t": "dhcp_client",
        "hostname": "landscape-e2e",
        "default_router": True,
        "custome_opts": [],
    },
}
api(path, config)
print("Switched wan0 to dhcp_client mode", flush=True)

# 2. Wait for DORA to complete and assign a lease from dnsmasq's pool.
leased_ip = wait_for(
    "wan0 DHCPv4 lease from dnsmasq pool",
    lambda: next((ip for ip in wan0_ipv4s() if ip in pool_ips), None),
    timeout=20,
)
print(f"PASS initial DORA lease acquired: {leased_ip}", flush=True)

# 3. Verify dnsmasq recorded the lease and LAN -> WAN HTTP works via NAT.
leases = peer(wan, "cat", "/tmp/dnsmasq.leases")
assert leased_ip in leases, f"leased IP {leased_ip} missing from dnsmasq.leases: {leases}"
wait_for("LAN -> WAN HTTP connectivity", lambda: (check_lan_to_wan_http(), True)[1], timeout=10)
print("PASS LAN -> WAN NAT forwarding works with DHCPv4 lease", flush=True)

# 4. Wait for unicast T1 renew (explicit T1=8s) to produce a second DHCPACK.
initial_acks = dnsmasq_ack_count()
assert initial_acks >= 1, f"expected at least 1 DHCPACK, log:\n{dnsmasq_log()}"
wait_for(
    "unicast DHCPv4 T1 renew DHCPACK",
    lambda: dnsmasq_ack_count() > initial_acks,
    timeout=18,
)
assert leased_ip in wan0_ipv4s(), f"lease {leased_ip} lost after renew: {wan0_ipv4s()}"
check_lan_to_wan_http()
print(f"PASS unicast T1 renew succeeded (DHCPACK count: {initial_acks} -> {dnsmasq_ack_count()})", flush=True)
