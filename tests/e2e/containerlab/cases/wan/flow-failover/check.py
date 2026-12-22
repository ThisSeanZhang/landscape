"""Check the active Flow Target and packets arriving at both WAN peers."""

import json
import subprocess
import sys
import time

router, client, wan, backup, api_script = sys.argv[1:]
peers = {"wan0": wan, "wan1": backup}
destinations = ["198.18.0.9", "2001:db8:ffff::9"]
probe_v4 = "198.51.100.9"
probe_v6 = "2001:db8:3000::9"
inactive = frozenset({"idle", "stopped"})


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


def router_api(path, method="GET", payload=None):
    args = ["bash", api_script, router, path, "-X", method]
    if payload is not None:
        args.extend(["--json", "@-"])
    body = json.dumps(payload) if payload is not None else None
    return json.loads(command(*args, body=body))["data"]


def api(path, method="GET", payload=None):
    return router_api(f"services/{path}", method, payload)


def configure_failover():
    primary, = api("wan-links")
    primary["name"] = "Primary"
    primary["session"]["pd"] = {"enable": True, "mac": "02:00:00:00:00:01", "expected_pd_len": 56}
    primary["health_check"] = {
        "enable": True, "probe": {"t": "icmp", "targets": [probe_v4]},
        "interval_secs": 1, "timeout_ms": 350, "failure_threshold": 2, "recovery_threshold": 2,
    }
    api(f"wan-links/{primary['id']}", "PUT", primary)

    # A client that misses Flow 7 must take wan1, even when the primary is healthy.
    router_api("interfaces/zone", "POST", {"iface_name": "wan1", "zone": "wan"})
    api("wan", "POST", {"iface_name": "wan1", "enable": True})
    secondary = api("wan-links", "POST", {
        "name": "Backup", "attach_iface_name": "wan1",
        "session": {
            "v4": {"enable": True, "model": {
                "t": "static", "ipv4": "203.0.113.2", "ipv4_mask": 24,
                "default_router": True, "default_router_ip": "203.0.113.1",
            }},
            "pd": {"enable": True, "default_router": True, "mac": "02:00:00:00:00:02", "expected_pd_len": 56},
        },
        "nat": {"enable": True},
    })
    router_api("flow/rules", "POST", {
        "flow_id": 7, "enable": True, "remark": "Dual-stack failover",
        "balance_mode": {"t": "failover"},
        "flow_match_rules": [{"mode": {"t": "mac", "mac_addr": "02:00:00:00:10:07"}}],
        "flow_targets": [
            {"target": {"t": "interface", "link_id": secondary["id"]}, "weight": 10},
            {"target": {"t": "interface", "link_id": primary["id"]}, "weight": 20},
        ],
    })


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


def health_state(status, target):
    if isinstance(status, str):
        return status
    running = status["running"]
    assert [probe["target"] for probe in running["probes"]] == [target], running
    return running["state"]


def check(state, ipv4, port, *, ipv6=None, state_v6=inactive, primary_pd=True):
    ipv6 = ipv6 or ipv4
    expected = dict(zip(destinations, (ipv4, ipv6), strict=True))
    deadline = time.monotonic() + 45
    while True:
        primary = runtime("wan0")
        secondary = runtime("wan1")
        current = health_state(primary["health_check"], probe_v4)
        current_v6 = health_state(primary["health_check_v6"], probe_v6)
        ready = (
            primary["v4"].get("t") == secondary["v4"].get("t") == "static"
            and ("bound" in primary["pd"]) == primary_pd
            and "bound" in secondary["pd"]
        )
        targets = selectors()
        if ready and current in state and current_v6 in state_v6 and all(
            selected(targets.get(dst), iface) for dst, iface in expected.items()
        ):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Expected HC {state}/{state_v6}, PD={primary_pd} and {expected}, "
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
    print(f"PASS wan0 HC4={current} HC6={current_v6} PD={primary_pd}, IPv4={ipv4} IPv6={ipv6} "
          f"(Flow 7, UDP {port})", flush=True)


configure_failover()
links = {link["attach_iface_name"]: link for link in api("wan-links")}
for iface, link in links.items():
    assert link["session"]["v4"]["model"]["default_router"] == (iface == "wan1"), link
    assert link["session"]["pd"]["default_router"] == (iface == "wan1"), link
assert not links["wan1"]["health_check"]["enable"]
check({"healthy"}, "wan0", 42101)
peer(wan, "ip", "addr", "del", f"{probe_v4}/32", "dev", "eth1")
check({"unhealthy"}, "wan1", 42102, ipv6="wan0")
peer(wan, "ip", "addr", "add", f"{probe_v4}/32", "dev", "eth1")
check({"healthy"}, "wan0", 42103)
peer(wan, "ip", "addr", "del", f"{probe_v4}/32", "dev", "eth1")
check({"unhealthy"}, "wan1", 42104, ipv6="wan0")

# Add the IPv6 target to the live list while the IPv4 target is still down.
path = f"wan-links/{links['wan0']['id']}"
peer(wan, "ip", "-6", "addr", "add", f"{probe_v6}/128", "dev", "eth1", "nodad")
config = api(path)
config["health_check"]["probe"]["targets"].append(probe_v6)
api(path, "PUT", config)
check({"unhealthy"}, "wan1", 42105, ipv6="wan0", state_v6={"healthy"})
peer(wan, "ip", "addr", "add", f"{probe_v4}/32", "dev", "eth1")
check({"healthy"}, "wan0", 42106, state_v6={"healthy"})

# Keep both PD leases and gateways intact throughout an IPv6-only outage.
peer(wan, "ip", "-6", "addr", "del", f"{probe_v6}/128", "dev", "eth1")
check({"healthy"}, "wan0", 42107, ipv6="wan1", state_v6={"unhealthy"})
peer(wan, "ip", "-6", "addr", "add", f"{probe_v6}/128", "dev", "eth1", "nodad")
check({"healthy"}, "wan0", 42108, state_v6={"healthy"})
peer(wan, "ip", "addr", "del", f"{probe_v4}/32", "dev", "eth1")
check({"unhealthy"}, "wan1", 42109, ipv6="wan0", state_v6={"healthy"})

# Stopping HC must clear the stale negative verdict while the probe is still unreachable.
config = api(path)
config["health_check"]["enable"] = False
api(path, "PUT", config)
check(inactive, "wan0", 42110)

# A missing PD lease moves only IPv6. Restoring it reunites the families.
for enabled, ipv6, port in [(False, "wan1", 42111), (True, "wan0", 42112)]:
    config = api(path)
    config["session"]["pd"]["enable"] = enabled
    api(path, "PUT", config)
    check(inactive, "wan0", port, ipv6=ipv6, primary_pd=enabled)

# Drop only the IPv4 gateway, keeping both PD leases. IPv6 remains on the primary.
for gateway, iface, port in [(None, "wan1", 42113), ("198.51.100.1", "wan0", 42114)]:
    config = api(path)
    config["session"]["v4"]["model"]["default_router_ip"] = gateway
    api(path, "PUT", config)
    check(inactive, iface, port, ipv6="wan0")
