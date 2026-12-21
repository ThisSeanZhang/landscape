"""Verify native eBPF VLAN 41 + DHCPv6-PD + VLAN gateway NS + IPv6 forwarding + neigh cleanup."""

from functools import cache
import json
import subprocess
import sys
import time

router, client, wan, api_script, gateway = sys.argv[1:]
offlink = "2001:db8:ffff::9"
pd_mac = "02:00:00:00:00:02"
zero_mac = "00:00:00:00:00:00"
roots = "/sys/fs/bpf/landscape/default/tc_chain/tc_wan_egress_roots"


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


def wait_for(description, predicate, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        val = predicate()
        if val:
            return val
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Timed out waiting for {description}")
        time.sleep(0.5)


def bpf(*args):
    return json.loads(peer(router, "bpftool", "-j", *args))


def root_id(slot):
    key = [str(byte) for byte in slot.to_bytes(4, sys.byteorder)]
    value = bpf("map", "lookup", "pinned", roots, "key", *key)["value"]
    return int.from_bytes(bytes(int(v, 16) for v in value), sys.byteorder)


@cache
def bss_map(program):
    maps = bpf("prog", "show", "id", str(program))["map_ids"]
    bss, = [m for m in maps if bpf("map", "show", "id", str(m))["name"].endswith(".bss")]
    return str(bss)


def confirmed(program):
    entry = bpf("map", "lookup", "id", bss_map(program), "key", "0", "0", "0", "0")
    fields = entry["formatted"]["value"][".bss"]
    word, = [field["confirmed_gateway_mac6"] for field in fields if "confirmed_gateway_mac6" in field]
    return word.to_bytes(8, sys.byteorder)[:6].hex(":")


def frames(packet_filter):
    return peer(wan, "tcpdump", "-nn", "-e", "-r", "/tmp/exchange.pcap", packet_filter).splitlines()


def set_wan_vlan_pd(enabled):
    path = f"wan-links/{link['id']}"
    config = api(path)
    config["vlan"] = {"t": "single", "vid": 41}
    config["session"]["pd"] = {
        "enable": enabled,
        "default_router": enabled,
        "mac": pd_mac,
        "expected_pd_len": 56,
    }
    api(path, config)


def check_frame(destination, port, mac):
    peer(
        client,
        "python3",
        "-c",
        "import socket,sys; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).sendto("
        "b'wan-pd-vlan', (sys.argv[1], int(sys.argv[2])))",
        destination,
        str(port),
    )
    probe_inner = f"ip6 and udp and dst port {port} and dst host {destination}"
    probe = f"vlan 41 and {probe_inner}"
    wait_for(f"VLAN 41 WAN frame for {destination}:{port}", lambda: frames(probe))
    expected_inner = f"ether src {router_mac} and ether dst {mac} and dst host {destination}"
    wrong = frames(f"vlan 41 and ({probe_inner}) and not ({expected_inner})")
    if wrong:
        raise AssertionError(f"Expected vlan 41 and {expected_inner}, captured {wrong}")
    print(f"PASS {destination}:{port} left the WAN tagged VLAN 41 for {mac}", flush=True)


link, = api("wan-links")
slot = link["link_chain_id"]
router_mac = peer(router, "cat", "/sys/class/net/wan0/address")
gateway_mac = peer(wan, "cat", "/sys/class/net/eth1.41/address")

# 1. Switch wan0 to native VLAN 41 + DHCPv6-PD via REST API.
set_wan_vlan_pd(True)

# 2. Confirm no kernel wan0.41 device exists on the router.
links = json.loads(peer(router, "ip", "-j", "link", "show"))
link_names = {dev["ifname"] for dev in links}
assert "wan0.41" not in link_names, f"unexpected kernel VLAN device wan0.41: {link_names}"

def confirmed_or_none():
    try:
        return confirmed(root_id(slot))
    except RuntimeError:
        return None


# 3. Wait for DHCPv6-PD over VLAN 41 and VLAN gateway NS confirmation.
wait_for("VLAN 41 gateway NS confirmation", lambda: confirmed_or_none() == gateway_mac, 40)
root = root_id(slot)
print(f"PASS VLAN 41 DHCPv6-PD and gateway NS confirmed {gateway_mac}", flush=True)

# 4. Verify kernel Permanent IPv6 neighbor was synced for the VLAN gateway.
neighs = peer(router, "ip", "-6", "neigh", "show", "dev", "wan0")
assert gateway in neighs and "PERMANENT" in neighs, f"expected permanent v6 neigh for {gateway}: {neighs}"
print(f"PASS synced permanent IPv6 gateway neighbor on wan0", flush=True)

# 5. Verify LAN -> WAN IPv6 forwarding exits tagged VLAN 41 with gateway MAC.
check_frame(offlink, 42001, gateway_mac)

# 6. Verify capture saw VLAN 41 on DHCPv6 and ICMPv6 NS/NA frames.
pcap = peer(wan, "tcpdump", "-nn", "-e", "-r", "/tmp/exchange.pcap")
vlan_lines = [line for line in pcap.splitlines() if "vlan 41" in line]
assert any("dhcp6" in line.lower() or ".546" in line or ".547" in line for line in vlan_lines), (
    "No VLAN 41 DHCPv6 frames captured"
)
assert any("neighbor solicitation" in line.lower() for line in vlan_lines), (
    "No VLAN 41 ICMPv6 NS frames captured"
)
assert any("neighbor advertisement" in line.lower() for line in vlan_lines), (
    "No VLAN 41 ICMPv6 NA frames captured"
)
print(f"PASS wire capture confirmed VLAN 41 on DHCPv6, NS/NA, and forwarded IPv6 ({len(vlan_lines)} frames)", flush=True)

# 7. Disabling PD clears both confirmed_gateway_mac6 and the permanent kernel neighbor.
set_wan_vlan_pd(False)
wait_for("IPv6 teardown", lambda: root_id(slot) != root, 20)
assert confirmed(root_id(slot)) == zero_mac, "IPv6 disable left a MAC in the root"
wait_for(
    "permanent IPv6 gateway neighbor cleanup",
    lambda: gateway not in peer(router, "ip", "-6", "neigh", "show", "dev", "wan0"),
    10,
)
print("PASS disabling PD cleared confirmed_gateway_mac6 and removed permanent IPv6 neighbor", flush=True)
