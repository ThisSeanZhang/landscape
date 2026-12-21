"""Dual-stack UDP echo probes and Ethernet checks at both ends of a PPPoE link."""
import selectors
import socket
import sys
import time
from pathlib import Path

from scapy.utils import RawPcapReader

CLIENT = "2001:db8:1000:1::2"
WAN6 = "2001:db8:ffff::9"
AC_MAC = bytes.fromhex("020000000102")
WAN_MAC = bytes.fromhex("020000000101")
ENDPOINTS = {
    "wan": [("203.0.113.53", 41001), (WAN6, 41002)],
    "client": [(CLIENT, 41003)],
}


def udp(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return socket.socket(family, socket.SOCK_DGRAM)


def serve(node):
    with selectors.DefaultSelector() as poll:
        for address, port in ENDPOINTS[node]:
            sock = udp(address)
            sock.bind((address, port))
            poll.register(sock, selectors.EVENT_READ)
        while True:
            for key, _ in poll.select():
                message, peer = key.fileobj.recvfrom(128)
                key.fileobj.sendto(message, peer)


def send(node, family=None):
    for address, port in ENDPOINTS[node]:
        if family == "v4" and ":" in address:
            continue
        with udp(address) as sock:
            if node == "client":
                sock.bind((WAN6, 0))
            elif ":" in address:
                sock.bind((CLIENT, 0))
            sock.settimeout(0.5)
            sock.connect((address, port))
            # Allow address and neighbour setup, then require consecutive replies.
            replies = 0
            for seq in range(24):
                message = f"echo-{port}-{seq}".encode()
                try:
                    sock.send(message)
                    replies = replies + 1 if sock.recv(128) == message else 0
                except (TimeoutError, ConnectionRefusedError):
                    replies = 0
                if replies == 5:
                    print(f"PASS: five consecutive UDP replies from {address} port {port}")
                    break
                time.sleep(0.1)
            else:
                sys.exit(f"UDP echo failed for {address}:{port}")


def frames():
    with RawPcapReader("/tmp/exchange.pcap") as pcap:
        return [packet for packet, _ in pcap]


def check_lan(gateway):
    client = bytes.fromhex(Path("/sys/class/net/eth1/address").read_text().replace(":", ""))
    expected = client + bytes.fromhex(gateway.replace(":", ""))
    packets = frames()
    assert packets, "no inbound IPv6 UDP frames on LAN"
    for packet in packets:
        assert packet[:12] == expected, f"wrong LAN MACs {packet[:12].hex(':')}"
    print("PASS: all inbound IPv6 probes used LAN gateway and client MACs")


def inspect_wan():
    packets = frames()
    sessions = [p[16:18] for p in packets if p[12:16] == bytes.fromhex("88631165")]
    assert len(sessions) == 1, f"unexpected PPPoE session count: {sessions}"
    seen = set()
    echoes = set()
    for p in packets:
        assert p[12:16] != bytes.fromhex("886311a7"), "unexpected PADT"
        if p[12:14] != b"\x88\x64" or p[16:18] != sessions[0]:
            continue
        proto = int.from_bytes(p[20:22], "big")
        if proto == 0xC021:
            assert p[22] not in (5, 6), "unexpected LCP termination"
            if len(seen) == 2 and p[22] == 10 and p[:12] == AC_MAC + WAN_MAC:
                echoes.add(p[23])
            continue
        if proto not in (0x21, 0x57) or b"echo-" not in p or p[6:12] == AC_MAC:
            continue
        assert p[:12] == AC_MAC + WAN_MAC, f"wrong PPPoE MACs {p[:12].hex(':')}"
        assert int.from_bytes(p[18:20], "big") == len(p) - 20, "invalid PPPoE length"
        seen.add(proto)
    assert seen == {0x21, 0x57}, f"missing encapsulated UDP traffic: {seen}"
    return len(echoes)


def check_wan():
    deadline = time.monotonic() + 8
    while inspect_wan() < 2:
        if time.monotonic() >= deadline:
            sys.exit("missing LCP Echo-Replies after dual-stack traffic")
        time.sleep(0.5)
    print("PASS: one PPPoE session, correct IPv4/IPv6 headers and two subsequent LCP replies")


if __name__ == "__main__":
    {"serve": serve, "send": send, "check-lan": check_lan, "check-wan": check_wan}[
        sys.argv[1]
    ](*sys.argv[2:])
