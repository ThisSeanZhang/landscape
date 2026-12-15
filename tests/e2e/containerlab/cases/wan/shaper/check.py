"""Verify the WAN egress CAKE shaper: tc tree, rate cap, QoS tin, hot teardown.

The single-WAN lab starts with a static WAN link (default TC dataplane), so the
shaper's egress QoS writes and the tc tree both apply. The case:
  1. creates a shaper for the WAN link through the REST API,
  2. asserts the HTB root + leaf cake (handle/parent/diffserv4) exist,
  3. adds a destination-IP rule with `qos=voice` for the WAN peer,
  4. uploads a fixed payload LAN->WAN (the direction that egresses wan0) and
     shows it is rate capped and classified into the CAKE Voice tin,
  5. deletes the WAN link and asserts the tc tree is torn down without a restart
     (exercises the WAN-link-change -> shaper reconcile wiring).
"""

import json
import re
import subprocess
import sys
import time

router, client, wan, api_script = sys.argv[1:]
EGRESS_KBPS = 10000
PAYLOAD_BYTES = 4 * 1024 * 1024
PRIME_BYTES = 256 * 1024
WAN_IP = "198.51.100.1"
SINK_PORT = 9000

SINK = r"""
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9000))
s.listen(16)
while True:
    c, _ = s.accept()
    while c.recv(65536):
        pass
    c.close()
"""

SENDER = r"""
import socket, sys, time
size = int(sys.argv[1])
host = sys.argv[2]
port = int(sys.argv[3])
s = None
deadline = time.monotonic() + 10
while True:
    try:
        s = socket.create_connection((host, port), timeout=5)
        break
    except OSError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.2)
buf = b"x" * 65536
start = time.monotonic()
sent = 0
while sent < size:
    n = min(len(buf), size - sent)
    s.sendall(buf[:n])
    sent += n
s.shutdown(socket.SHUT_WR)
s.close()
print(time.monotonic() - start)
"""


def command(*args, body=None, timeout=60):
    result = subprocess.run(
        args, input=body, text=True, capture_output=True, timeout=timeout
    )
    if result.returncode:
        raise RuntimeError(
            f"{args}: {result.stderr.strip()} {result.stdout.strip()}"
        )
    return result.stdout.strip()


def peer(node, *args, timeout=30):
    return command("docker", "exec", node, *args, timeout=timeout)


def services_api(path, method="GET", update=None):
    args = ["bash", api_script, router, f"services/{path}"]
    if method == "GET":
        return json.loads(command(*args))["data"]
    return json.loads(
        command(*args, "-X", method, "--json", "@-", body=json.dumps(update))
    )["data"]


def flow_api(path, update):
    args = ["bash", api_script, router, f"flow/{path}", "-X", "POST", "--json", "@-"]
    return json.loads(command(*args, body=json.dumps(update)))["data"]


def delete_link(link_id):
    # The DELETE stops the link service before replying; give it more than the
    # shared helper's 5s budget.
    script = (
        "token=$(cat /var/lib/landscape/landscape_api_token); "
        "exec curl -kfsS --max-time 30 -X DELETE "
        '-H "Authorization: Bearer $token" '
        f'"https://127.0.0.1:6443/api/v1/services/wan-links/{link_id}"'
    )
    peer(router, "sh", "-ec", script)


def wait_for(description, predicate, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Timed out waiting for {description}")
        time.sleep(0.5)


def qdisc_text():
    return peer(router, "tc", "qdisc", "show", "dev", "wan0")


def cake_installed(chain):
    leaf = format(0x100 + chain, "x")
    text = qdisc_text()
    return (
        f"cake {leaf}:" in text
        and f"parent 4c53:{chain:x}" in text
        and "diffserv4" in text
    )


def teardown_done():
    text = qdisc_text()
    return "htb" not in text and "cake" not in text


def cake_tin_bytes():
    """[bulk, best_effort, video, voice] byte counters from `tc -s qdisc`."""
    lines = peer(router, "tc", "-s", "qdisc", "show", "dev", "wan0").splitlines()
    for index, line in enumerate(lines):
        if "Bulk" in line and "Voice" in line:
            for probe in lines[index + 1 : index + 16]:
                parts = probe.split()
                if parts and parts[0] == "bytes" and len(parts) >= 5:
                    return [int(value) for value in parts[1:5]]
    raise RuntimeError("cake per-tin byte counters not found in tc output")


def upload(size, host=WAN_IP):
    return float(
        peer(
            client,
            "python3",
            "-c",
            SENDER,
            str(size),
            host,
            str(SINK_PORT),
            timeout=40,
        )
    )


link, = services_api("wan-links")
chain = link["link_chain_id"]
assert chain != 0, f"WAN link has no assigned chain id: {link}"
print(f"WAN link {link['id']} chain_id={chain}", flush=True)

services_api(
    "wan-link-shapers",
    method="POST",
    update={
        "link_id": link["id"],
        "enable": True,
        "egress_kbps": EGRESS_KBPS,
        "diffserv": "diffserv4",
        "overhead": None,
        "mpu": None,
        "wash": False,
        "ack_filter": False,
        "name": "e2e",
    },
)
wait_for("the HTB+cake shaper tree", lambda: cake_installed(chain))
filters = peer(router, "tc", "filter", "show", "dev", "wan0")
assert "fw" in filters, f"missing fw dispatcher filter: {filters}"
print("PASS egress HTB root + leaf cake (diffserv4) + fw filter installed", flush=True)

# A TCP sink on the WAN so uploads (LAN->WAN) egress wan0, where cake lives.
peer(wan, "sh", "-c", f"cat > /tmp/sink.py <<'PY'\n{SINK}\nPY")
peer(wan, "sh", "-c", "nohup python3 /tmp/sink.py >/tmp/sink.out 2>&1 &")

rule = flow_api(
    "dst_ip_rules",
    {
        "enable": True,
        "flow_id": 0,
        "index": 1000,
        "mark": {
            "action": {"t": "keep_going"},
            "flow_id": 0,
            "allow_reuse_port": False,
        },
        "name": "e2e-voice",
        "override_dns": False,
        "qos": "voice",
        "remark": "e2e",
        "source": [{"t": "config", "ip": WAN_IP, "prefix": 32}],
    },
)
print(f"added dst-ip rule {rule.get('id')} qos=voice -> {WAN_IP}/32", flush=True)

# Wait until the rule is live: a small upload must start landing in Voice.
start_voice = cake_tin_bytes()[3]
deadline = time.monotonic() + 15
while True:
    upload(PRIME_BYTES)
    if cake_tin_bytes()[3] > start_voice:
        break
    if time.monotonic() >= deadline:
        raise RuntimeError("voice QoS rule did not take effect in the datapath")
print("PASS voice rule active in the datapath", flush=True)

time.sleep(0.3)
before = cake_tin_bytes()

elapsed = upload(PAYLOAD_BYTES)
speed = PAYLOAD_BYTES / elapsed
print(f"measured upload speed: {speed / 1e6:.3f} MB/s over {elapsed:.2f}s", flush=True)
# 10 Mbit/s ~= 1.25 MB/s; an unshaped veth would be far faster.
assert speed < 2_000_000, f"egress was not shaped: {speed / 1e6:.1f} MB/s"
assert speed > 100_000, f"upload too slow / stalled: {speed / 1e6:.3f} MB/s"
print(
    f"PASS egress capped at {speed * 8 / 1e6:.1f} Mbit/s (configured {EGRESS_KBPS / 1000:.0f} Mbit)",
    flush=True,
)

after = cake_tin_bytes()
delta = [a - b for a, b in zip(after, before)]
print(
    f"tin byte deltas: bulk={delta[0]} best_effort={delta[1]} "
    f"video={delta[2]} voice={delta[3]}",
    flush=True,
)
assert delta[3] > PAYLOAD_BYTES * 3 // 4, (
    f"upload did not enter the Voice tin (voice delta {delta[3]})"
)
assert delta[1] < PAYLOAD_BYTES // 4, (
    f"upload leaked into Best Effort instead of the configured tin ({delta[1]})"
)
print("PASS upload classified into the CAKE Voice tin", flush=True)

# Unclassified traffic (no matching rule, fresh destination) must default to
# Best Effort instead of falling back to DSCP (unreliable under native PPPoE).
OTHER_IP = "198.51.100.7"
peer(wan, "ip", "addr", "add", f"{OTHER_IP}/24", "dev", "eth1")
time.sleep(0.5)
before_unclassified = cake_tin_bytes()
upload(PAYLOAD_BYTES, OTHER_IP)
after_unclassified = cake_tin_bytes()
unclassified = [a - b for a, b in zip(after_unclassified, before_unclassified)]
print(
    f"unclassified tin byte deltas: bulk={unclassified[0]} "
    f"best_effort={unclassified[1]} video={unclassified[2]} voice={unclassified[3]}",
    flush=True,
)
assert unclassified[1] > PAYLOAD_BYTES * 3 // 4, (
    f"unclassified upload did not default to Best Effort (delta {unclassified[1]})"
)
assert unclassified[3] < PAYLOAD_BYTES // 4, (
    f"unclassified upload leaked into Voice ({unclassified[3]})"
)
print("PASS unclassified upload defaults to the Best Effort tin", flush=True)

# Deleting the WAN link must remove the tc tree via the shaper reconcile hook.
print("deleting WAN link...", flush=True)
delete_link(link["id"])
wait_for("the shaper tree to be torn down", teardown_done, timeout=30)
print("PASS tc shaper tree removed after WAN link delete (hot reconcile)", flush=True)
