"""WAN fixture and probes for a pppd link with an unchanged IPCP peer."""

import errno
import select
import socket
import subprocess
import sys
import time

from dnslib import A, DNSRecord, QTYPE, RCODE, RR

UPSTREAM = "203.0.113.53"
LAN_DNS = "192.0.2.1"


def serve():
    # Return the observed WAN source, so a stale session cannot pass.
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as direct,
    ):
        server.bind((UPSTREAM, 8053))
        direct.bind((UPSTREAM, 9080))
        while True:
            sock = select.select([server, direct], [], [])[0][0]
            data, peer = sock.recvfrom(4096)
            if sock is direct:
                sock.sendto(data + b" " + peer[0].encode(), peer)
                continue
            request = DNSRecord.parse(data)
            reply = request.reply()
            name = request.q.qname
            print(name, peer, flush=True)
            if request.q.qtype == QTYPE.A:
                reply.add_answer(RR(name, QTYPE.A, ttl=1, rdata=A(peer[0])))
            sock.sendto(reply.pack(), peer)


def echo(expected):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        sock.connect((UPSTREAM, 9080))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            nonce = str(time.monotonic_ns()).encode()
            sock.send(nonce)
            try:
                if sock.recv(128) == nonce + b" " + expected.encode():
                    print(f"LAN UDP echo from {UPSTREAM} via NAT {expected}")
                    return
            except TimeoutError:
                continue
    sys.exit(f"Missing LAN UDP reply via {expected}")


def dns(expected):
    deadline = time.monotonic() + 35
    while True:
        name = f"q{time.monotonic_ns()}.redial.example.org."
        query = DNSRecord.question(name)
        try:
            reply = DNSRecord.parse(query.send(LAN_DNS, 53, timeout=3))
        except TimeoutError:
            result = "timeout"
        else:
            if reply.header.id != query.header.id or reply.q != query.q:
                sys.exit(f"Unexpected DNS reply: {reply}")
            result = RCODE[reply.header.rcode]
            if result == "NOERROR":
                if [str(r.rdata) for r in reply.rr if r.rtype == QTYPE.A] != [expected]:
                    sys.exit(f"Unexpected WAN source or cached DNS reply: {reply}")
                print(f"LAN DNS {name} returned {expected}")
                return
        if expected == "failure":
            if result != "SERVFAIL":
                sys.exit(f"Expected a SERVFAIL response, got {result}")
            print(f"LAN DNS {name} failed with {result}")
            return
        if time.monotonic() >= deadline or result not in ("SERVFAIL", "timeout"):
            sys.exit(f"LAN DNS {name} returned {result}, expected {expected}")
        time.sleep(1)


def routes(expected):
    print(subprocess.check_output(["ip", "-4", "route"], text=True).strip())
    for mark in (0x8000, 0x8001):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            error = sock.connect_ex((UPSTREAM, 8053))
            source = sock.getsockname()[0]
            print(f"SO_MARK={mark:#x} source={source} errno={error}")
            if expected == "failure":
                if error != errno.ENETUNREACH:
                    sys.exit("Expected ENETUNREACH on the router")
            elif error or source != expected:
                sys.exit(f"Expected a route via {expected}")


if __name__ == "__main__":
    {"serve": serve, "echo": echo, "dns": dns, "routes": routes}[sys.argv[1]](*sys.argv[2:])
