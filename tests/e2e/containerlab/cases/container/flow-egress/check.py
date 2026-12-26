"""Exercise a native container as a Flow egress target over veth/Tproxy."""

import hashlib
import json
import os
import subprocess
import sys
import time

router, client, api_script, image_ref = sys.argv[1:]

CLIENT_MAC = "02:00:00:00:20:10"
CLIENT_IP = "192.0.2.10"
FLOW_ID = 9
TARGET_HOST = "198.51.100.1"
TARGET_PORT = 8080
CONTAINER_NAME = "flow-edge"


def command(*args, body=None, timeout=15):
    result = subprocess.run(
        args, input=body, capture_output=True, text=True, timeout=timeout
    )
    if result.returncode:
        raise RuntimeError(f"{args}: {result.stderr} {result.stdout}")
    return result.stdout.strip()


def router_api(path, method="GET", payload=None):
    args = ["bash", api_script, router, path, "-X", method]
    if payload is not None:
        args.extend(["--json", "@-"])
    body = json.dumps(payload) if payload is not None else None
    return json.loads(command(*args, body=body))["data"]


def container_logs(container_id):
    result = router_api(f"container/containers/{container_id}/logs?tail_bytes=65536")
    return result["logs"]


def wait_until(what, check, timeout=20, interval=0.25):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except Exception as error:
            last = error
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {what}: {last}")


def create_container():
    payload = {
        "enable": True,
        "config": {
            "name": CONTAINER_NAME,
            "image": image_ref,
            "security": {
                "run_as": "0:0",
                "run_as_root": True,
                "cap_add": ["CAP_NET_RAW", "CAP_NET_ADMIN"],
            },
            "flow_edge": {
                "enable": True,
                "mode": "tproxy",
                "server_addr": "0.0.0.0",
                "server_addr_v6": "::",
                "server_port": 12345,
                "enable_icmp_passthrough": False,
                "icmp_mark_value": 2,
            },
        },
        "network_mode": "veth",
        "ipv4": "10.77.0.2",
        "host_ipv4": "10.77.0.1",
        "mac": "02:00:00:00:77:02",
        "remark": "Flow egress container target",
    }
    return router_api("container/containers", "POST", payload)


def start_container(container_id):
    state = router_api(f"container/containers/{container_id}/start", "POST")
    assert state["status"] == "running", state
    return state


def wait_listening(container_id, minimum=1):
    def check():
        logs = container_logs(container_id)
        if logs.count("listening on") >= minimum:
            return True
        if "panicked" in logs or "listener unavailable" in logs:
            raise AssertionError(f"test server failed to start:\n{logs}")
        return False

    wait_until("container test server listening", check)


def create_flow_rule(container_id):
    router_api(
        "flow/rules",
        "POST",
        {
            "flow_id": FLOW_ID,
            "enable": True,
            "name": "container-flow-egress",
            "remark": "native container Flow egress",
            "balance_mode": {"t": "dst_ip"},
            "flow_match_rules": [{"mode": {"t": "mac", "mac_addr": CLIENT_MAC}}],
            "flow_targets": [
                {
                    "target": {
                        "t": "native_container",
                        "container_id": container_id,
                    },
                    "weight": 1,
                }
            ],
        },
    )


def wait_flow_target():
    def check():
        result = router_api(
            "services/routing/trace/verdict",
            "POST",
            {
                "flow_id": FLOW_ID,
                "dst_ips": [TARGET_HOST],
                "l4_proto": 6,
            },
        )
        verdict = result["verdicts"][0]
        egress = verdict.get("egress")
        if not egress or egress["target_flow_id"] != FLOW_ID:
            return None
        candidates = egress.get("candidates", [])
        matching = [
            candidate
            for candidate in candidates
            if candidate["kind"] == "native_container"
            and candidate["selected"]
            and candidate["iface_name"]
            and candidate["iface_name"].startswith("ldv-")
        ]
        if len(candidates) == 1 and matching:
            return egress
        return None

    return wait_until("Flow target to resolve to the native container", check)


def probe_marker(marker):
    script = """
import socket
import sys
import time

host, port, marker = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
deadline = time.monotonic() + 20
last = None
while time.monotonic() < deadline:
    try:
        with socket.create_connection((host, port), timeout=2) as sock:
            sock.settimeout(2)
            sock.sendall(marker)
            data = b""
            while len(data) < len(marker):
                chunk = sock.recv(len(marker) - len(data))
                if not chunk:
                    break
                data += chunk
            if data == marker:
                print("ECHO_OK")
                raise SystemExit(0)
            last = f"unexpected echo: {data!r}"
    except Exception as error:
        last = error
    time.sleep(0.5)
raise SystemExit(f"probe failed: {last}")
"""
    result = command(
        "docker", "exec", client, "python3", "-c", script,
        TARGET_HOST, str(TARGET_PORT), marker,
        timeout=30,
    )
    assert result == "ECHO_OK", result


def container_netns(container_id):
    short = hashlib.sha256(container_id.lower().encode()).hexdigest()[:8]
    return f"ld-{short}"


def ingress_filter(netns):
    result = subprocess.run(
        ["docker", "exec", router, "tc", "-n", netns, "filter", "show", "dev", "eth0", "ingress"],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode:
        raise RuntimeError(f"tc filter show failed: {result.stderr}")
    return result.stdout


def netns_exists(netns):
    result = subprocess.run(
        ["docker", "exec", router, "test", "-e", f"/run/netns/{netns}"],
        capture_output=True, text=True, timeout=10,
    )
    return result.returncode == 0


def route_owner_present(container_id):
    status = router_api("services/routing/status")
    owners = [entry["owner"] for entry in status["ipv4_wan"]]
    return any(
        isinstance(owner, dict) and owner.get("NativeContainer") == container_id
        for owner in owners
    )


container = create_container()
container_id = container["id"]
try:
    start_container(container_id)
    wait_listening(container_id)

    create_flow_rule(container_id)
    egress = wait_flow_target()
    assert egress["selected_target"]["kind"] == "native_container", egress
    match = router_api(
        "services/routing/trace/flow_match", "POST", {"src_mac": CLIENT_MAC}
    )
    assert match["flow_id_by_mac"] == FLOW_ID, match

    netns = container_netns(container_id)
    wait_until(
        "tproxy_ingress TC filter in container netns",
        lambda: "tproxy_ingress" in ingress_filter(netns),
    )

    marker = f"flow-edge-check-{router}"
    probe_marker(marker)

    logs = wait_until(
        "container server to log the redirected connection",
        lambda: (
            lambda value: value
            if marker in value and "local: Ok(198.51.100.1:8080)" in value
            and "peer: Ok(192.0.2.10:" in value
            else None
        )(container_logs(container_id)),
    )
    print(f"PASS tproxy flow target; server log tail:\n{logs.splitlines()[-8:]}", flush=True)

    # Stop must remove the netns/TC edge and unregister the route target.
    router_api(f"container/containers/{container_id}/stop", "POST")
    wait_until("container netns cleanup", lambda: not netns_exists(netns))
    wait_until("native route target cleanup", lambda: not route_owner_present(container_id))

    # Restart must re-attach the edge and register the route again.
    start_container(container_id)
    wait_listening(container_id, minimum=2)
    wait_flow_target()
    marker2 = f"flow-edge-restart-{router}"
    probe_marker(marker2)
    wait_until(
        "container server to log the restarted connection",
        lambda: marker2 in container_logs(container_id),
    )
except Exception:
    try:
        print("DEBUG container logs:\n" + container_logs(container_id), flush=True)
    except Exception as log_error:
        print(f"DEBUG failed to fetch container logs: {log_error}", flush=True)
    raise
finally:
    if os.environ.get("E2E_KEEP_LAB") != "1":
        try:
            router_api(f"container/containers/{container_id}/delete?force=true", "DELETE")
        except Exception:
            pass
