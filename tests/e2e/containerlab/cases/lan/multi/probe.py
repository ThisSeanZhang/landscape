"""Exercise LAN services and the data plane in an isolated Containerlab lab."""
import ipaddress
import json
import os
import subprocess
import sys
import time

lab, api_script, proxy_id = sys.argv[1:4]
router, client, trunk, access, proxy, wan = [
    f"clab-{lab}-{node}" for node in ("router", "client", "trunk", "access", "proxy", "wan")
]
guest = (trunk, "v20")
iot = (trunk, "v30")


def command(*args, body=None, timeout=15):
    proc = subprocess.run(args, input=body, text=True, capture_output=True, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(f"{args}: {proc.stderr.strip()} {proc.stdout.strip()}")
    return proc.stdout.strip()


def peer(node, *args, detach=False, **options):
    prefix = ["docker", "exec", "-d" if detach else "-i"]
    if isinstance(node, tuple):
        return command(*prefix, node[0], "ip", "netns", "exec", node[1], *args, **options)
    return command(*prefix, node, *args, **options)


def router_api(path, method="GET", body=None, *, error=None):
    args = ["bash", api_script, router, path, "-X", method]
    if body is not None:
        args.extend(["--json", "@-"])
    args.extend(["--no-fail", "--write-out", "\n%{http_code}"])
    response, status = command(*args, body=json.dumps(body) if body is not None else None).rsplit("\n", 1)
    result = json.loads(response)
    assert (int(status), result.get("error_id")) == (error or (200, None)), (path, status, result)
    return result["data"]


def api(path, method="GET", body=None, *, error=None):
    return router_api(f"services/{path}", method, body, error=error)


def configure_lans():
    lans = {n["mode"]["vid"]: n["id"] for n in api("lan-networks")}
    assert set(lans) == {10, 20, 30}, lans
    router_api("interfaces/zone", "POST", {"iface_name": "lan2", "zone": "lan"})
    api(f"lan-networks/{lans[20]}/members/lan2", "PUT", {"tagged": False})
    for vid, network_id in lans.items():
        api("lan_ipv6", "POST", {
            "lan_network_id": network_id, "enable": True,
            "config": {"mode": "slaac", "lifetime": 60, "prefix_groups": [{
                "group_id": f"lan{vid}",
                "parent": {"t": "static", "base_prefix": f"2001:db8:{vid}::", "parent_prefix_len": 56},
                "ra": {"pool_index": vid // 10},
            }]},
        })
    return lans[20]


def configure_policy():
    link, = api("wan-links")
    router_api("flow/rules", "POST", {
        "flow_id": 7, "enable": True, "remark": "Tagged client to Docker",
        "flow_match_rules": [{"mode": {"t": "mac", "mac_addr": "02:00:00:00:30:09"}}],
        "flow_targets": [{"target": {"t": "netns", "container_name": proxy}}],
    })
    router_api("flow/rules", "POST", {
        "flow_id": 8, "enable": True, "remark": "Source IP overrides the MAC rule",
        "flow_match_rules": [{"mode": {"t": "ip", "ip": "10.0.30.88", "prefix_len": 32}}],
        "flow_targets": [{"target": {"t": "interface", "link_id": link["id"]}}],
    })
    for domain, flow, address in [
        ("v6.example.org", 0, "2001:db8:10::53"),
        ("split.example.org", 0, "192.0.2.100"),
        ("split.example.org", 7, "192.0.2.107"),
        ("split.example.org", 8, "192.0.2.108"),
    ]:
        router_api("dns/redirects", "POST", {
            "remark": f"{domain} on flow {flow}", "enable": True,
            "match_rules": [{"t": "config", "match_type": "domain", "value": domain}],
            "result_info": [address], "apply_flows": [flow],
        })


def wait(description, check, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(0.3)
    raise RuntimeError(f"Timed out waiting for {description}")


def mac(node, dev):
    return peer(node, "cat", f"/sys/class/net/{dev}/address")


def addresses(node, dev, family):
    info, = json.loads(peer(node, "ip", "-j", "addr", "show", "dev", dev))
    return [a["local"] for a in info["addr_info"]
            if a["family"] == family and a["scope"] == "global" and not a.get("tentative")]


def lease(node, dev, network):
    peer(node, "udhcpc", "-f", "-q", "-n", "-t", "6", "-T", "2", "-i", dev, timeout=20)
    ip, = addresses(node, dev, "inet")
    gateway = f"{network}.1"
    assert ip.startswith(network + ".") and 100 <= int(ip.split(".")[-1]) < 150, ip
    routes = json.loads(peer(node, "ip", "-j", "-4", "route", "show", "default"))
    assert [(r["dev"], r.get("gateway")) for r in routes] == [(dev, gateway)], routes
    return ip


def check_hooks():
    mode = os.environ.get("E2E_LAN_XDP", "0")
    native = {"1": {"lan0", "lan1", "lan2", "wan0"}, "mixed": {"lan1"}, "0": set()}[mode]
    for link in json.loads(peer(router, "ip", "-j", "link")):
        name = link["ifname"]
        xdp = link.get("xdp", {})
        if name in native:
            assert xdp.get("mode") == 1, (name, xdp)
            if name != "wan0":
                assert xdp["prog"]["name"] == "xdp_lan_member", xdp
        else:
            assert not xdp, (name, xdp)
    # A native RX hook alone cannot prove that a peer can receive redirects.
    if native:
        rows = json.loads(peer(router, "bpftool", "-j", "map", "dump", "pinned",
                               "/sys/fs/bpf/landscape/default/xdp_redirect_able"))

        def number(raw):
            return int.from_bytes(bytes(int(b, 16) for b in raw), sys.byteorder)

        targets = {number(row["key"]) for row in rows if number(row["value"])}
        for name in ("lan0", "lan1", "lan2", "wan0"):
            assert (ifindex(name) in targets) == (name in native), (name, targets)
    status = api("lan-networks/status")
    assert not status["missing_ifaces"], status
    ifaces = {p["iface_name"]: p for p in status["ifaces"]}
    for name in ("lan0", "lan1", "lan2"):
        iface = ifaces[name]
        assert iface["tc"] and iface["ifindex"] == ifindex(name), iface
        assert iface["xdp"] == (name in native), iface
        assert iface["xdp_fallback"] == (None if name in native else "not_requested"), iface
    assert {10, 20, 30} <= {s["vid"] for s in status["svis"] if s["up"]}
    print("PASS live TC/XDP status and native XDP interfaces", sorted(native))


def setup():
    check_hooks()
    for dev in ("lan0", "lan1", "lan2"):
        assert "tc_lan_member" in peer(router, "tc", "filter", "show", "dev", dev, "ingress")
    rows = json.loads(peer(router, "bridge", "-j", "vlan", "show"))
    modes = {r["ifname"]: {v["vlan"]: v.get("flags", []) for v in r["vlans"]}
             for r in rows if r["ifname"].startswith("lan")}
    native = ["PVID", "Egress Untagged"]
    assert modes == {"lan0": {10: native}, "lan1": {10: native, 20: [], 30: []},
                     "lan2": {20: native}}, modes
    home = lease(client, "eth1", "192.0.2")
    other = lease(trunk, "eth1", "192.0.2")
    tagged = lease(guest, "eth1.20", "10.0.20")
    devices = lease(iot, "eth1.30", "10.0.30")
    untagged = lease(access, "eth1", "10.0.20")
    assert len({home, other, tagged, devices, untagged}) == 5
    print("PASS Native 10, tagged 20/30 and access 20 DHCP pools", home, other, tagged, devices, untagged)
    return home, other, tagged, devices, untagged


def ifindex(dev):
    return int(peer(router, "cat", f"/sys/class/net/{dev}/ifindex"))


def vmac(ip, index):
    addr = ipaddress.ip_address(ip)
    key = addr.packed + index.to_bytes(4, sys.byteorder)
    name = f"/sys/fs/bpf/landscape/default/ip{addr.version}_vmac"
    rows = json.loads(peer(router, "bpftool", "-j", "map", "dump", "pinned", name))
    for row in rows:
        if bytes(int(b, 16) for b in row["key"]) == key:
            raw = bytes(int(b, 16) for b in row["value"])
            assert len(raw) == 28
            return int.from_bytes(raw[:4], sys.byteorder), raw[4:10].hex(":"), raw[19]


def expect_exit(ip, vid, port, dest, tagged):
    index = ifindex(f"ld_sw.{vid}")
    expected = (ifindex(port) if port else 0, dest, int(tagged))
    wait(f"VMAC {ip} on {index} -> {expected}", lambda: vmac(ip, index) == expected)


def serve(node, port):
    peer(node, "sh", "-ec", 'mkdir -p /tmp/web && echo "$1" >/tmp/web/marker', "sh", lab)
    peer(node, "python3", "-m", "http.server", str(port), "--bind", "::",
         "--directory", "/tmp/web", detach=True)


def fetch(node, ip, port, source=None):
    host = f"[{ip}]" if ":" in ip else ip
    bind = ["--interface", source] if source else []
    result = peer(node, "curl", "-fsS", "--noproxy", "*", "--max-time", "2", "--retry", "4",
                  "--retry-all-errors", "--retry-delay", "1", *bind, f"http://{host}:{port}/marker")
    assert result == lab, (node, ip, result)


def frames(node, path="/tmp/exchange.pcap"):
    return peer(node, "tcpdump", "-nn", "-e", "-r", path).splitlines()


def wire(node, pattern, vid=None, dest=None):
    packets = [line for line in frames(node) if pattern in line
               and (not dest or f" > {dest}," in line)]
    assert packets, (node, pattern)
    for line in packets:
        tags = [int(part.split(",")[0]) for part in line.split("vlan ")[1:]]
        assert tags == ([] if vid is None else [vid]), line


def capture_svi():
    # An HTTP GET to port 8081 must go straight to the known member.
    # An FDB miss later in the test is a positive control for this capture.
    peer(router, "sh", "-ec", """exec tcpdump --immediate-mode -U -ni ld_sw.20 -Q out \
         -w /tmp/svi.pcap 'tcp dst port 8081' 2>/tmp/svi.log""", detach=True)
    peer(router, "timeout", "10", "sh", "-ec",
         'until grep -q "listening on" /tmp/svi.log; do sleep 0.1; done')


def traffic(home, other, tagged, devices, untagged):
    peer(wan, "sh", "-ec", 'echo "$1" >/tmp/marker', "sh", lab)
    serve(guest, 8081)
    serve(client, 8082)
    serve(iot, 8083)
    serve(access, 8084)
    expect_exit(home, 10, "lan0", mac(client, "eth1"), False)
    expect_exit(other, 10, "lan1", mac(trunk, "eth1"), False)
    expect_exit(tagged, 20, "lan1", mac(guest, "eth1.20"), True)
    expect_exit(devices, 30, "lan1", mac(iot, "eth1.30"), True)
    expect_exit(untagged, 20, "lan2", mac(access, "eth1"), False)
    for node, port in [(guest, 8081), (client, 8082), (iot, 8083), (access, 8084)]:
        wait(f"HTTP on {node}:{port}", lambda: f":{port} " in peer(node, "ss", "-lnt"), 30)
    capture_svi()
    fetch(client, tagged, 8081)
    fetch(guest, home, 8082)
    fetch(guest, devices, 8083)
    fetch(iot, tagged, 8081)
    fetch(trunk, home, 8082)
    fetch(guest, untagged, 8084)
    fetch(guest, "198.51.100.1", 8080)
    fetch(trunk, "198.51.100.1", 8080)
    logs = subprocess.check_output(["docker", "logs", wan], stderr=subprocess.STDOUT, text=True)
    assert sum(line.startswith("198.51.100.2 - - [") and '"GET /marker HTTP/1.1" 200' in line
               for line in logs.splitlines()) >= 2, logs
    wire(trunk, f"{home}.8082 > {tagged}.", 20)
    wire(trunk, f"{home}.8082 > {other}.")
    wire(trunk, f"{devices}.8083 > {tagged}.", 20, mac(guest, "eth1.20"))
    wire(trunk, f"{tagged}.8081 > {devices}.", 30, mac(iot, "eth1.30"))
    wire(trunk, f"198.51.100.1.8080 > {tagged}.", 20)
    wire(trunk, f"198.51.100.1.8080 > {other}.")
    wire(client, f"{tagged}.8081 > {home}.")
    assert not frames(router, "/tmp/svi.pcap"), "Known destination unexpectedly used SVI"
    print("PASS L2, inter-LAN, same-trunk routing, WAN NAT and exact VLAN tags")
    host6, = wait("client SLAAC", lambda: addresses(client, "eth1", "inet6"), 35)
    tagged6, = wait("tagged SLAAC", lambda: addresses(guest, "eth1.20", "inet6"), 35)
    fetch(client, tagged6, 8081)
    fetch(guest, host6, 8082)
    wire(trunk, f"{host6}.8082 > {tagged6}.", 20)
    wire(client, f"{tagged6}.8081 > {host6}.")
    expect_exit(tagged6, 20, "lan1", mac(guest, "eth1.20"), True)
    print("PASS inter-LAN SLAAC and IPv6 forwarding", host6, tagged6)


def fallback(tagged):
    target = mac(guest, "eth1.20")
    peer(router, "ip", "neigh", "replace", tagged, "lladdr", target, "nud", "permanent",
         "dev", "ld_sw.20")
    peer(router, "bridge", "fdb", "del", target, "dev", "lan1", "master", "vlan", "20")
    expect_exit(tagged, 20, None, target, False)
    fetch(client, tagged, 8081)
    wait("SVI forwarding on FDB miss", lambda: any(f" > {tagged}.8081:" in line
                                                  for line in frames(router, "/tmp/svi.pcap")))
    peer(router, "bridge", "fdb", "replace", target, "dev", "lan1", "master", "dynamic", "vlan", "20")
    expect_exit(tagged, 20, "lan1", target, True)
    peer(router, "ip", "neigh", "del", tagged, "dev", "ld_sw.20")
    index = ifindex("ld_sw.20")
    wait("neighbour removal", lambda: vmac(tagged, index) is None)
    fetch(client, tagged, 8081)
    expect_exit(tagged, 20, "lan1", target, True)
    print("PASS FDB deletion used SVI, neighbour deletion triggered ARP and restored direct exit")


def mobility():
    # Move the same IP and MAC from access to trunk. Generate real ARP requests
    # on each peer so the bridge learns the change from the wire.
    ip, dest = "10.0.20.240", "02:00:00:00:20:f0"
    for node, parent, port, tagged in [(access, "eth1", "lan2", False),
                                        (guest, "eth1.20", "lan1", True)]:
        peer(node, "ip", "link", "add", "link", parent, "name", "roam", "address", dest,
             "type", "macvlan", "mode", "bridge")
        peer(node, "ip", "link", "set", "roam", "up")
        peer(node, "ip", "addr", "add", ip + "/24", "dev", "roam")
        peer(node, "python3", "-c", """
import socket
s = socket.socket(type=socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'roam')
s.bind(('10.0.20.240', 0))
s.sendto(b'roam', ('10.0.20.1', 43111))
""")
        expect_exit(ip, 20, port, dest, tagged)
        fetch(client, ip, 8081 if tagged else 8084)
        peer(node, "ip", "link", "del", "roam")
    print("PASS same host moved from lan2 untagged to lan1 VLAN 20")


def change_membership(lan20, tagged, untagged):
    path = f"lan-networks/{lan20}/members/lan2"
    index = ifindex("ld_sw.20")
    api(path, "DELETE")
    assert not api("lan-networks/ifaces/lan2")
    link, = json.loads(peer(router, "ip", "-j", "link", "show", "lan2"))
    assert not link.get("xdp"), link
    assert "tc_lan_member" not in peer(router, "tc", "filter", "show", "dev", "lan2", "ingress")
    assert (vmac(untagged, index) or (0,))[0] == 0
    fetch(client, tagged, 8081)
    api(path, "PUT", {"tagged": False})
    check_hooks()
    assert "tc_lan_member" in peer(router, "tc", "filter", "show", "dev", "lan2", "ingress")
    peer(access, "ip", "neigh", "flush", "dev", "eth1")
    fetch(access, "198.51.100.1", 8080)
    expect_exit(untagged, 20, "lan2", mac(access, "eth1"), False)
    print("PASS removing and reattaching an access member retained the trunk")


def recreate(tagged):
    old = ifindex("ld_sw.20")
    peer(router, "ip", "link", "del", "ld_sw.20")

    def recovered():
        links = json.loads(peer(router, "ip", "-j", "addr"))
        return any(dev["ifname"] == "ld_sw.20" and dev["ifindex"] != old and
                   any(a["local"] == "10.0.20.1" for a in dev["addr_info"]) for dev in links)

    wait("SVI recreation with IPv4 service", recovered, 30)
    assert vmac(tagged, old) is None
    fetch(guest, "198.51.100.1", 8080)
    fetch(client, tagged, 8081)
    expect_exit(tagged, 20, "lan1", mac(guest, "eth1.20"), True)
    check_hooks()
    print("PASS SVI recreation retired old VMAC scope", old, "->", ifindex("ld_sw.20"))


def dns(node, source, gateway, last, interface=""):
    result = peer(node, "python3", "-c", """
import socket, sys
from scapy.layers.dns import DNS, DNSQR

source, gateway, interface = sys.argv[1:]
query = DNS(id=0x6666, rd=1, qd=DNSQR(qname="split.example.org", qtype="A"))
scope = (0, socket.if_nametoindex(interface)) if interface else ()
family = socket.AF_INET6 if interface else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.bind((source, 0, *scope))
    sock.connect((gateway, 53, *scope))
    sock.send(bytes(query))
    reply = DNS(sock.recv(4096))
assert reply.id == query.id and reply.qr and reply.rcode == 0 and reply.ancount == 1, reply
print(reply.an[0].rdata)
""", source, gateway, interface)
    assert result == f"192.0.2.{last}", (source, gateway, result)


def register_proxy():
    idx = peer(proxy, "cat", "/sys/class/net/eth1/iflink")
    assert int(idx) == ifindex("proxy0")
    peer(router, "python3", "-c", """
import socket, json, sys
with socket.socket(socket.AF_UNIX) as sock:
    sock.connect('/var/lib/landscape/unix_link/register.sock')
    sock.sendall(json.dumps(dict(id=sys.argv[1], ifindex=int(sys.argv[2]))).encode())
""", proxy_id, idx)
    wait("Docker inspect", lambda: f"/containers/{proxy_id}/json" in
         peer(router, "cat", "/tmp/docker-info.log"))


def policy(home, devices):
    register_proxy()
    dns(client, home, "192.0.2.1", 100)
    dns(iot, devices, "10.0.30.1", 107)
    peer(iot, "python3", "-c", """
import socket, sys
with socket.socket(type=socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], 0))
    for _ in range(2):
        sock.sendto(b'flow7', ('203.0.113.77', 47007))
""", devices)
    pattern = " > 203.0.113.77.47007:"
    wait("two Docker frames", lambda: sum(pattern in line and devices in line
                                         for line in frames(proxy)) >= 2)
    # Docker encodes the flow ID in its own VLAN header, replacing the LAN tag.
    wire(proxy, pattern, 0xc00 | 7)
    override = "10.0.30.88"
    peer(iot, "ip", "addr", "add", override + "/24", "dev", "eth1.30")
    dns(iot, override, "10.0.30.1", 108)
    fetch(iot, "198.51.100.1", 8080, source=override)
    wire(trunk, f"198.51.100.1.8080 > {override}.", 30)
    assert not any(f"{override}." in line for line in frames(proxy))
    peer(iot, "ip", "addr", "del", override + "/24", "dev", "eth1.30")
    print("PASS DNS by default/MAC/IP, Docker flow 7, source IP override to WAN on flow 8")


def duplicate_link_local():
    addr = "fe80::9"
    for node, vid, port in [(guest, 20, 8081), (iot, 30, 8083)]:
        peer(node, "ip", "-6", "addr", "add", addr + "/64", "dev", f"eth1.{vid}", "nodad")
        fetch(router, f"{addr}%25ld_sw.{vid}", port)
    expect_exit(addr, 20, "lan1", mac(guest, "eth1.20"), True)
    expect_exit(addr, 30, "lan1", mac(iot, "eth1.30"), True)
    # Same source IP and gateway address on both VLANs. Only the MAC rule
    # selects flow 7 for the second client.
    for node, vid, last in [(guest, 20, 100), (iot, 30, 107)]:
        info, = json.loads(peer(router, "ip", "-j", "-6", "addr", "show", "dev", f"ld_sw.{vid}"))
        gateway, = [a["local"] for a in info["addr_info"] if a["scope"] == "link"]
        dns(node, addr, gateway, last, f"eth1.{vid}")
    print("PASS DNS selects distinct flows for the same link-local source on VLAN 20/30")
    peer(router, "ip", "-6", "neigh", "del", addr, "dev", "ld_sw.20")
    idx = ifindex("ld_sw.20")
    wait("scoped IPv6 removal", lambda: vmac(addr, idx) is None)
    expect_exit(addr, 30, "lan1", mac(iot, "eth1.30"), True)
    fetch(router, f"{addr}%25ld_sw.30", 8083)
    print("PASS duplicate fe80::9 on VLAN 20/30 and independent neighbour removal")


def edit_topology(lan20):
    path = "lan-networks/topology"
    before = api(path)
    ids = []
    for vid, port in [(101, "lan0"), (102, "lan2")]:
        network = api("lan-networks", "POST", {"mode": {"t": "vlan_filtering", "vid": vid}})
        ids.append(network["id"])
        api(f"lan-networks/{network['id']}/members/{port}", "PUT", {"tagged": True})

    def temporary_tags():
        rows = json.loads(peer(router, "bridge", "-j", "vlan", "show"))
        return {(row["ifname"], entry["vlan"]) for row in rows
                if row["ifname"] in ("lan0", "lan2") for entry in row["vlans"]
                if entry["vlan"] in (101, 102) and not entry.get("flags")}

    assert temporary_tags() == {("lan0", 101), ("lan2", 102)}
    first, second = (f"lan-networks/{i}" for i in ids)
    change = api(first)
    change["mode"]["vid"] = 102
    api(first, "PUT", change, error=(409, "lan_network.vid_in_use"))
    assert temporary_tags() == {("lan0", 101), ("lan2", 102)}
    for endpoint, vid in [(first, 103), (second, 101), (first, 102)]:
        network = api(endpoint)
        network["mode"]["vid"] = vid
        api(endpoint, "PUT", network)
    api(first, "PUT", change, error=(409, "config.conflict"))
    assert temporary_tags() == {("lan0", 102), ("lan2", 101)}
    # Only the original routed VID is active on this shared interface.
    def routed():
        return next(p["routed_vids"] for p in api("lan-networks/status")["ifaces"]
                    if p["iface_name"] == "lan0")
    assert routed() == [10]
    for enabled in [True, False, True]:
        network = api(first)
        network["enable_routing"] = enabled
        api(first, "PUT", network)
        assert set(routed()) == ({10, 102} if enabled else {10})
    orphans = {o["iface_name"]: o["id"] for o in api("lan/orphans")}
    route = "lan/orphans/" + orphans["legacy-lan"]
    api(f"{route}/{lan20}", "PUT", error=(409, "lan_network.service_exists"))
    assert len(api("lan/orphans")) == 2
    api(f"{route}/{ids[0]}", "PUT")
    assert api("dhcp_v4/" + ids[0])["enable"] and set(routed()) == {10, 102}
    api("lan/orphans/" + orphans["legacy-unused"], "DELETE")
    assert not api("lan/orphans")
    print("PASS orphan collision, recovery, program update and deletion")
    for endpoint in [first, second]:
        api(endpoint, "DELETE")
    assert api(path) == before and not temporary_tags()
    assert routed() == [10]
    check_hooks()
    print("PASS per-network saves, stale write, VID release and explicit deletion")


def port_limits(lan20, tagged):
    access_path = "lan-networks/ifaces/lan0"
    old = api(access_path)
    api(f"lan-networks/{lan20}/members/lan0", "PUT", {"tagged": False},
        error=(409, "lan_network.duplicate_untagged"))
    assert old and api(access_path) == old
    fetch(client, tagged, 8081)
    print("PASS second Native LAN rejected with existing membership and forwarding intact")

    # Keep the Native LAN plus VLANs 20 and 30. Fill the remaining six
    # tagged slots using the same atomic port update as the UI.
    extra = [api("lan-networks", "POST", {"mode": {"t": "vlan_filtering", "vid": vid}, "name": f"Extra {vid}"})["id"]
             for vid in range(12, 19)]
    path = "lan-networks/ifaces/lan1"
    original = api(path)
    desired = {m["lan_network_id"]: m["tagged"] for m in original}
    desired.update(dict.fromkeys(extra[:6], True))
    api(path, "PUT", {
        "versions": {m["lan_network_id"]: m["update_at"] for m in original},
        "tagged_by_network": desired,
    })
    full = api(path)
    assert {m["lan_network_id"]: m["tagged"] for m in full} == desired
    api(f"lan-networks/{extra[-1]}/members/lan1", "PUT", {"tagged": True},
        error=(422, "lan_network.too_many_tagged"))
    assert api(path) == full
    check_trunk()
    fetch(client, tagged, 8081)
    fetch(trunk, "198.51.100.1", 8080)
    print("PASS Native plus eight tagged LANs, ninth rejected without changing the trunk")


def check_trunk():
    entry, = json.loads(peer(router, "bridge", "-j", "vlan", "show", "dev", "lan1"))
    modes = {v["vlan"]: v.get("flags", []) for v in entry["vlans"]}
    assert modes.pop(10) == ["PVID", "Egress Untagged"]
    assert modes == {v: [] for v in (12, 13, 14, 15, 16, 17, 20, 30)}, modes


def after_restart():
    assert not api("lan/orphans")
    check_hooks()
    check_trunk()
    tagged, = addresses(guest, "eth1.20", "inet")
    devices, = addresses(iot, "eth1.30", "inet")
    fetch(guest, "198.51.100.1", 8080)
    fetch(client, tagged, 8081)
    expect_exit(tagged, 20, "lan1", mac(guest, "eth1.20"), True)
    dns(iot, devices, "10.0.30.1", 107)
    print("PASS WAN, inter-LAN routing, VMAC and MAC-based DNS after restarting Landscape")


if __name__ == "__main__":
    if sys.argv[4:] == ["--after-restart"]:
        after_restart()
    else:
        lan20 = configure_lans()
        configure_policy()
        home, other, tagged, devices, untagged = setup()
        traffic(home, other, tagged, devices, untagged)
        fallback(tagged)
        mobility()
        change_membership(lan20, tagged, untagged)
        recreate(tagged)
        policy(home, devices)
        duplicate_link_local()
        edit_topology(lan20)
        port_limits(lan20, tagged)
