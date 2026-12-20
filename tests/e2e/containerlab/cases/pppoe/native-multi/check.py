"""Verify NAT and the return path on both links, including after a redial."""
import socket
import sys
import time


def probe(client):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        sock.bind((client, 0))
        sock.connect(("198.51.100.1", 9080))
        nonce = str(time.monotonic_ns()).encode()
        sock.send(nonce)
        seq, addr = sock.recv(128).split()
        assert seq == nonce
        return addr.decode()


previous = sys.argv[1:]
changed = int(previous.pop()) if previous else None
deadline = time.monotonic() + 45
last = None
while time.monotonic() < deadline:
    try:
        current = [probe(f"192.0.2.{host}") for host in (10, 11)]
        last = current
        if current[0] != current[1]:
            if not previous or (
                current[changed] != previous[changed]
                and current[1 - changed] == previous[1 - changed]
            ):
                print(*current)
                break
    except OSError as exc:
        last = exc
    time.sleep(0.2)
else:
    sys.exit(f"Dual PPPoE probe timed out, previous {previous}, last result {last}")
