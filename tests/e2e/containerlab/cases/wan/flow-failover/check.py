"""Check the active Flow Target and packets arriving at both WAN peers."""

import json
import subprocess
import sys
import time

router, client, wan, backup, api_script = sys.argv[1:]
peers = {"wan0": wan, "wan1": backup}
destinations = ["198.18.0.9", "2001:db8:ffff::9"]


SEND = """
import socket
import sys

dst, port = sys.argv[1:]
family = socket.AF_INET6 if ":" in dst else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as sock:
    sock.sendto(b"flow-failover", (dst, int(port)))
"""


def command(*args, body=None):
    result = subprocess.run(args, input=body, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"{args}: {result.stderr} {result.stdout}")
    return result.stdout.strip()


def peer(node, *args):
    return command("docker", "exec", node, *args)


def api(path, method="GET", payload=None):
    args = ["bash", api_script, router, f"services/{path}", "-X", method]
    if payload is not None:
        args.extend(["--json", "@-"])
    body = json.dumps(payload) if payload is not None else None
    return json.loads(command(*args, body=body))["data"]


def runtime(iface):
    return api(f"wan-links/{links[iface]['id']}/runtime-status")


def selectors():
    result = api("routing/trace/verdict", "POST", {"flow_id": 7, "dst_ips": destinations})
    return {v["dst_ip"]: v.get("egress") for v in result["verdicts"]}


def selected(egress, iface):
    return (
        egress and egress["target_flow_id"] == 7
        and egress["balance_mode"]["t"] == "failover"
        and len(egress["candidates"]) == 1
        and egress["candidates"][0]["link_chain_id"] == links[iface]["link_chain_id"]
        and egress["candidates"][0]["iface_name"] == iface
        and egress["candidates"][0]["selected"]
    )


def frames(node, dst, port):
    return peer(node, "tcpdump", "-nn", "-r", "/tmp/exchange.pcap",
                f"udp and dst port {port} and dst host {dst}")


def check(state, ipv4, port, *, ipv6=None, primary_pd=True):
    ipv6 = ipv6 or ipv4
    expected = dict(zip(destinations, (ipv4, ipv6), strict=True))
    deadline = time.monotonic() + 45
    while True:
        primary = runtime("wan0")
        secondary = runtime("wan1")
        hc = primary["health_check"]
        current = hc["running"]["state"] if isinstance(hc, dict) else hc
        ready = (
            primary["v4"].get("t") == secondary["v4"].get("t") == "static"
            and ("bound" in primary["pd"]) == primary_pd
            and "bound" in secondary["pd"]
        )
        targets = selectors()
        if ready and current in state and all(
            selected(targets.get(dst), iface) for dst, iface in expected.items()
        ):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Expected HC {state}, PD={primary_pd} and {expected}, "
                f"got {primary}, {secondary}, {targets}"
            )
        time.sleep(0.4)

    # Same source and destination IPs across phases exercise LAN cache invalidation.
    for dst, iface in expected.items():
        other = backup if iface == "wan0" else wan
        for _ in range(10):
            peer(client, "python3", "-c", SEND, dst, str(port))
            time.sleep(0.2)
            if frames(peers[iface], dst, port):
                break
        else:
            raise AssertionError(f"No packet to {dst}:{port} on {iface}")
        assert not frames(other, dst, port), f"Unexpected packet to {dst}:{port} on standby"
    print(f"PASS wan0 HC={current} PD={primary_pd}, IPv4={ipv4} IPv6={ipv6} "
          f"(Flow 7, UDP {port})", flush=True)


links = {link["attach_iface_name"]: link for link in api("wan-links")}
assert not links["wan1"]["health_check"]["enable"]
check({"healthy"}, "wan0", 42101)
peer(wan, "ip", "addr", "del", "198.51.100.9/32", "dev", "eth1")
check({"unhealthy"}, "wan1", 42102, ipv6="wan0")
peer(wan, "ip", "addr", "add", "198.51.100.9/32", "dev", "eth1")
check({"healthy"}, "wan0", 42103)
peer(wan, "ip", "addr", "del", "198.51.100.9/32", "dev", "eth1")
check({"unhealthy"}, "wan1", 42104, ipv6="wan0")

# Stopping HC must clear the stale negative verdict while the probe is still unreachable.
path = f"wan-links/{links['wan0']['id']}"
config = api(path)
config["health_check"]["enable"] = False
api(path, "PUT", config)
check({"idle", "stopped"}, "wan0", 42105)

# A missing PD lease moves only IPv6. Restoring it reunites the families.
for enabled, ipv6, port in [(False, "wan1", 42106), (True, "wan0", 42107)]:
    config = api(path)
    config["session"]["pd"]["enable"] = enabled
    api(path, "PUT", config)
    check({"idle", "stopped"}, "wan0", port, ipv6=ipv6, primary_pd=enabled)

# Drop only the IPv4 gateway, keeping both PD leases. IPv6 remains on the primary.
for gateway, iface, port in [(None, "wan1", 42108), ("198.51.100.1", "wan0", 42109)]:
    config = api(path)
    config["session"]["v4"]["model"]["default_router_ip"] = gateway
    api(path, "PUT", config)
    check({"idle", "stopped"}, iface, port, ipv6="wan0")
