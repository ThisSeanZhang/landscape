"""Isolated DoH origin, independent marked DoH client and LAN DNS probe."""

import asyncio
import itertools
import socket
import ssl
import sys
import time
from collections import Counter

from dnslib import A, DNSRecord, QTYPE, RCODE, RR
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, ResponseReceived, StreamEnded, StreamReset

DOMAIN = "doh.example.org"
IDS = itertools.count(1)


async def handle(reader, writer):
    peer, port = writer.get_extra_info("peername")[:2]
    upstream = writer.get_extra_info("sockname")[0]
    conn = next(IDS)
    h2 = H2Connection(config=H2Configuration(client_side=False))
    h2.initiate_connection()
    writer.write(h2.data_to_send())
    bodies = {}
    try:
        if writer.get_extra_info("ssl_object").selected_alpn_protocol() != "h2":
            raise ValueError("Expected HTTP/2")
        while data := await reader.read(65536):
            # Dual upstream queries may cancel the slower stream. A reset
            # may already have arrived in the same read as END_STREAM.
            events = h2.receive_data(data)
            resets = {event.stream_id for event in events if isinstance(event, StreamReset)}
            for event in events:
                sid = getattr(event, "stream_id", None)
                if isinstance(event, RequestReceived):
                    headers = dict(event.headers)
                    if headers[b":method"] != b"POST" or headers[b":path"] != b"/dns-query":
                        raise ValueError(headers)
                    bodies[sid] = bytearray()
                elif isinstance(event, DataReceived):
                    bodies[sid].extend(event.data)
                    h2.acknowledge_received_data(event.flow_controlled_length, sid)
                elif isinstance(event, StreamReset):
                    bodies.pop(sid, None)
                elif isinstance(event, StreamEnded) and sid not in resets:
                    query = DNSRecord.parse(bytes(bodies.pop(sid)))
                    print(f"h2 conn={conn} stream={sid} dst={upstream} source={peer}:{port} {query.q.qname}")
                    reply = query.reply()
                    if query.q.qtype == QTYPE.A:
                        reply.add_answer(RR(query.q.qname, QTYPE.A, ttl=1, rdata=A(peer)))
                    body = bytes(reply.pack())
                    h2.send_headers(sid, [(":status", "200"), ("content-type", "application/dns-message"),
                                          ("content-length", str(len(body)))])
                    h2.send_data(sid, body, end_stream=True)
            writer.write(h2.data_to_send())
            await writer.drain()
    except ConnectionResetError:
        print(f"reset by peer conn={conn}")
    finally:
        print(f"closed conn={conn}")
        writer.close()


async def serve():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tmp/server.crt", "/tmp/server.key")
    ctx.set_alpn_protocols(["h2"])
    server = await asyncio.start_server(handle, "0.0.0.0", 443, ssl=ctx)
    async with server:
        await server.serve_forever()


def fresh(query, origin):
    """Open a new marked connection, independent of Landscape's resolver."""
    ctx = ssl.create_default_context(cafile="/tmp/ca.crt")
    ctx.set_alpn_protocols(["h2"])
    with socket.socket() as tcp:
        tcp.settimeout(3)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x8000)
        tcp.connect((origin, 443))
        with ctx.wrap_socket(tcp, server_hostname=DOMAIN) as tls:
            if tls.selected_alpn_protocol() != "h2":
                sys.exit("Missing h2 ALPN")
            h2 = H2Connection()
            h2.initiate_connection()
            h2.send_headers(1, [(":method", "POST"), (":scheme", "https"), (":authority", DOMAIN),
                                (":path", "/dns-query"), ("content-type", "application/dns-message")])
            h2.send_data(1, bytes(query.pack()), end_stream=True)
            tls.sendall(h2.data_to_send())
            body = bytearray()
            while data := tls.recv(65536):
                for event in h2.receive_data(data):
                    if isinstance(event, ResponseReceived) and dict(event.headers)[b":status"] != b"200":
                        sys.exit("DoH request failed")
                    if isinstance(event, DataReceived):
                        body.extend(event.data)
                    if isinstance(event, StreamEnded):
                        return bytes(body)
    sys.exit("Unexpected DoH EOF")


def check(mode, label, expected, origin=None):
    query = DNSRecord.question(f"{label}.redial.example.org.")
    start = time.monotonic()
    try:
        wire = fresh(query, origin) if mode == "fresh" else query.send("192.0.2.1", 53, timeout=6)
    except TimeoutError:
        sys.exit("timeout")
    reply = DNSRecord.parse(wire)
    if reply.header.id != query.header.id or reply.q != query.q:
        sys.exit(f"Unexpected DNS response: {reply}")
    if reply.header.rcode:
        sys.exit(RCODE[reply.header.rcode])
    if [str(rr.rdata) for rr in reply.rr if rr.rtype == QTYPE.A] != [expected]:
        sys.exit(f"Unexpected source address: {reply}")
    print(f"{mode} {label} A={expected} latency={(time.monotonic()-start)*1000:.1f}ms")


def burst(expected, phase):
    """One bounded burst of distinct, uncached LAN queries."""
    counts = Counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("192.0.2.1", 53))
        pending = set()
        start = time.monotonic()
        for i in range(128):
            query = DNSRecord.question(f"burst-{phase}-{i}.redial.example.org.")
            pending.add(str(query.q.qname))
            sock.send(query.pack())
        while pending:
            remaining = 6 - (time.monotonic() - start)
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                reply = DNSRecord.parse(sock.recv(4096))
            except TimeoutError:
                break
            pending.remove(str(reply.q.qname))
            if not reply.header.rcode and [str(r.rdata) for r in reply.rr] != [expected]:
                sys.exit(f"Unexpected source in burst: {reply}")
            counts[RCODE[reply.header.rcode]] += 1
        print(f"Burst {phase} replies={dict(counts)} timeout={len(pending)} elapsed={time.monotonic()-start:.3f}s")
        if counts["NOERROR"] != 128:
            sys.exit(2)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        asyncio.run(serve())
    elif sys.argv[1] == "burst":
        burst(sys.argv[2], sys.argv[3])
    else:
        check(*sys.argv[1:])
