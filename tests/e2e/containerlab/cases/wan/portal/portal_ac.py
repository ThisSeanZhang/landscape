#!/usr/bin/env python3
"""Pure-Linux nftables Captive Portal AC supporting generic HTTP, Dr.COM, SRun 4000, and Ruijie ePortal."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

PORTAL_IP = "198.51.100.1"
EXPECTED_USER = os.environ["LANDSCAPE_LAB_PORTAL_USER"]
EXPECTED_PASS = os.environ["LANDSCAPE_LAB_PORTAL_PASSWORD"]
SRUN_CHALLENGE = "0123456789abcdef" * 4
SRUN_ALPHABET = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
SRUN_B64_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    SRUN_ALPHABET,
)

# Generated locally for the mock Portal. The test key is public and must never be reused.
RUIJIE_RSA_E = "10001"
RUIJIE_RSA_N = "b197906489ce8cc7df962164167457ebdeecbecba72858d518ce9636edde9fb40e5ac4e6be0f9d9d8534be208888b97d15269e6dfb845fc2a03a57e95da6113acbb2b31f3bde3171d3901687a263f752f61cfc76e7514c56e777a9f9465938c94e3fd136cd54d634f17664d2254515587482eb4354cace2bbe0f61aa567f7af7"
RUIJIE_RSA_D = "29bf45543d08ef13353e278f4dafffd314ce76738d51f0bff75ae8f8f4a5f6c8eeeeeb868a7b4543f84253c776111df98775529cec194c218664f0b18d3032b0493a3ecf52ba22e05f54b8c40533ebe56538eca96d8b1be02b40d143e40be02ef8baaac6482751dd0b2456b1c80fad561758818d5c856a4037701d384cc85421"

NFT_RULESET = f"""
table inet portal_ac
delete table inet portal_ac
table inet portal_ac {{
    set allowed_v4 {{
        type ipv4_addr
        flags timeout
    }}

    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth1" ip saddr != @allowed_v4 ip daddr != {PORTAL_IP} tcp dport 80 redirect to :8080
    }}

    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "eth1" oifname "eth2" ip saddr @allowed_v4 accept
        iifname "eth1" oifname "eth2" drop
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth2" masquerade
    }}
}}
"""


def srun_xencode(msg: bytes, key: bytes) -> bytes:
    if not msg:
        return b""

    def pack(data: bytes, include_len: bool) -> list[int]:
        out = []
        for i in range(0, len(data), 4):
            chunk = data[i : i + 4].ljust(4, b"\x00")
            out.append(int.from_bytes(chunk, "little"))
        if include_len:
            out.append(len(data))
        return out

    pwd = pack(msg, True)
    pwdk = pack(key, False)
    while len(pwdk) < 4:
        pwdk.append(0)
    n = len(pwd) - 1
    z = pwd[n]
    c = 0x86014019 | 0x183639A0
    q = math.floor(6 + 52 / (n + 1))
    d = 0
    while q > 0:
        d = (d + c) & 0xFFFFFFFF
        e = (d >> 2) & 3
        for p in range(n):
            y = pwd[p + 1]
            m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF))
            m = (m + ((((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y)))) & 0xFFFFFFFF
            m = (m + (pwdk[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF
            pwd[p] = (pwd[p] + m) & 0xFFFFFFFF
            z = pwd[p]
        y = pwd[0]
        m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF))
        m = (m + ((((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y)))) & 0xFFFFFFFF
        m = (m + (pwdk[(n & 3) ^ e] ^ z)) & 0xFFFFFFFF
        pwd[n] = (pwd[n] + m) & 0xFFFFFFFF
        z = pwd[n]
        q -= 1
    return b"".join(w.to_bytes(4, "little") for w in pwd)


def srun_verify(params: dict[str, str], expected_ac_id: str, src_ip: str) -> bool:
    username = params.get("username", "")
    ip = params.get("ip", "")
    ac_id = params.get("ac_id", "")
    if username != EXPECTED_USER or ac_id != expected_ac_id or ip != src_ip:
        return False
    hmd5 = hmac.new(SRUN_CHALLENGE.encode(), EXPECTED_PASS.encode(), hashlib.md5).hexdigest()
    if params.get("password") != "{MD5}" + hmd5:
        return False
    info_json = json.dumps(
        {
            "username": username,
            "password": EXPECTED_PASS,
            "ip": ip,
            "acid": ac_id,
            "enc_ver": "srun_bx1",
        },
        separators=(",", ":"),
    ).encode()
    encoded = srun_xencode(info_json, SRUN_CHALLENGE.encode())
    expected_info = "{SRBX1}" + base64.b64encode(encoded).decode().translate(SRUN_B64_TRANS)
    if params.get("info") != expected_info:
        return False
    chk = "".join(
        SRUN_CHALLENGE + field
        for field in (username, hmd5, ac_id, ip, "200", "1", expected_info)
    )
    expected_chksum = hashlib.sha1(chk.encode()).hexdigest()
    return params.get("chksum") == expected_chksum


class PortalState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.intercept_mode = "redirect302"
        self.session_timeout = 15
        self.srun_ac_id = "7"
        self.ruijie_service = "campus"
        self.ruijie_sessions: dict[str, str] = {}  # userIndex -> ip
        self.events: list[dict[str, object]] = []

    def init_nft(self) -> None:
        subprocess.run(["nft", "-f", "-"], input=NFT_RULESET, text=True, check=True)

    def allow_ip(self, ip: str, ttl: int | None = None) -> None:
        timeout = ttl if ttl is not None else self.session_timeout
        with self.lock:
            subprocess.run(
                ["nft", "delete", "element", "inet", "portal_ac", "allowed_v4", f"{{ {ip} }}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            subprocess.run(
                [
                    "nft",
                    "add",
                    "element",
                    "inet",
                    "portal_ac",
                    "allowed_v4",
                    f"{{ {ip} timeout {timeout}s }}",
                ],
                check=True,
            )

    def revoke_ip(self, ip: str) -> None:
        with self.lock:
            subprocess.run(
                ["nft", "delete", "element", "inet", "portal_ac", "allowed_v4", f"{{ {ip} }}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

    def active_ips(self) -> list[str]:
        with self.lock:
            out = subprocess.run(
                ["nft", "-j", "list", "set", "inet", "portal_ac", "allowed_v4"],
                stdout=subprocess.PIPE,
                text=True,
                check=True,
            ).stdout
        ips: list[str] = []
        for entry in json.loads(out).get("nftables", []):
            s = entry.get("set")
            if not s or "elem" not in s:
                continue
            for item in s["elem"]:
                if isinstance(item, str):
                    ips.append(item)
                elif isinstance(item, dict) and "elem" in item:
                    val = item["elem"].get("val")
                    if isinstance(val, str):
                        ips.append(val)
        return sorted(ips)

    def record(self, kind: str, **details: object) -> None:
        with self.lock:
            self.events.append({"kind": kind, **details})


STATE = PortalState()


class BaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    connection_policy = "close"

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def send_raw(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", self.connection_policy)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def read_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[-1] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def query_map(self) -> dict[str, str]:
        return {k: v[-1] for k, v in parse_qs(urlparse(self.path).query, keep_blank_values=True).items()}


def ruijie_query(src_ip: str) -> str:
    return f"mac=aa:bb:cc:dd:ee:ff&userip={src_ip}"


class CaptiveHandler(BaseHandler):
    """Port 8080: receives kernel-DNATed HTTP traffic from unauthenticated WAN clients."""

    # The old TCP flow remains redirected even after a successful login.
    connection_policy = "keep-alive"

    def do_GET(self) -> None:
        src_ip = self.client_address[0]
        host = self.headers.get("Host", "probe.test")
        original = f"http://{host}{self.path}"
        mode = STATE.intercept_mode
        if mode == "ruijie_html":
            qs = ruijie_query(src_ip)
            html = (
                f"<html><body><script>top.self.location.href="
                f"'http://portal.test/eportal/index.jsp?{qs}'</script></body></html>"
            ).encode("utf-8")
            self.send_raw(200, html, {"Content-Type": "text/html; charset=utf-8"})
            return
        location = f"http://portal.test/login?dst={quote(original, safe='')}"
        self.send_raw(302, b"", {"Location": location})


class PortalPort80Handler(BaseHandler):
    """Port 80: generic HTTP login/logout, Dr.COM chkstatus, SRun 4000, and Ruijie ePortal."""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = self.query_map()
        src_ip = self.client_address[0]

        if parsed.path == "/logout":
            STATE.revoke_ip(src_ip)
            STATE.record("http_logout", ip=src_ip)
            self.send_raw(200, b"logged-out", {"Content-Type": "text/plain"})
            return

        if parsed.path == "/drcom/chkstatus":
            cb = query.get("callback", "dr1002")
            online = 1 if src_ip in STATE.active_ips() else 0
            # Emit GBK Chinese inside JSONP without charset header to exercise GB18030 fallback.
            body = (
                f'{cb}({{"result":{online},"NID":"'.encode("ascii")
                + "认证网关".encode("gbk")
                + b'"});'
            )
            self.send_raw(200, body, {"Set-Cookie": "drcom_sid=lab-cookie; Path=/"})
            return

        if parsed.path == "/cgi-bin/rad_user_info":
            cb = query.get("callback", "_")
            host = self.headers.get("Host", "")
            STATE.record("srun_probe", ip=src_ip, host=host)
            if src_ip in STATE.active_ips():
                payload = json.dumps({"error": "ok", "user_name": EXPECTED_USER, "online_ip": src_ip})
            else:
                payload = json.dumps({"error": "not_online_error"})
            self.send_raw(200, f"{cb}({payload})".encode("utf-8"))
            return

        if parsed.path == "/cgi-bin/get_challenge":
            cb = query.get("callback", "_")
            payload = json.dumps(
                {
                    "challenge": SRUN_CHALLENGE,
                    "client_ip": src_ip,
                    "ecode": 0,
                    "error": "ok",
                    "res": "ok",
                }
            )
            self.send_raw(200, f"{cb}({payload})".encode("utf-8"))
            return

        if parsed.path == "/cgi-bin/srun_portal":
            cb = query.get("callback", "_")
            action = query.get("action")
            if action == "login":
                if srun_verify(query, STATE.srun_ac_id, src_ip):
                    STATE.allow_ip(src_ip)
                    STATE.record("srun_login", ip=src_ip, host=self.headers.get("Host", ""))
                    self.send_raw(200, f'{cb}({{"error":"ok","res":"ok"}})'.encode("utf-8"))
                else:
                    self.send_raw(
                        200,
                        f'{cb}({{"error":"login_error","error_msg":"E2553: Password is error."}})'.encode("utf-8"),
                    )
                return
            if action == "logout":
                if (
                    query.get("username") == EXPECTED_USER
                    and query.get("ac_id") == STATE.srun_ac_id
                    and query.get("ip") == src_ip
                ):
                    STATE.revoke_ip(src_ip)
                    STATE.record("srun_logout", ip=src_ip)
                    self.send_raw(200, f'{cb}({{"error":"ok"}})'.encode("utf-8"))
                else:
                    self.send_raw(400, f'{cb}({{"error":"logout_error"}})'.encode("utf-8"))
                return

        self.send_raw(404, b"not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        query = self.query_map()
        form = self.read_form()
        src_ip = self.client_address[0]

        if parsed.path == "/login":
            if (
                form.get("username") == EXPECTED_USER
                and form.get("password") == EXPECTED_PASS
                and form.get("dst", "").startswith("http://probe.test/")
            ):
                STATE.allow_ip(src_ip)
                STATE.record("http_login", ip=src_ip, dst=form.get("dst"))
                self.send_raw(200, b"ok", {"Content-Type": "text/plain"})
            else:
                self.send_raw(403, b"invalid credentials", {"Content-Type": "text/plain"})
            return

        if parsed.path == "/eportal/InterFace.do":
            method = query.get("method")
            if method in ("pageInfo", "login") and form.get("queryString") != ruijie_query(src_ip):
                self.send_raw(400, b"incorrect queryString")
                return
            if method == "pageInfo":
                payload = json.dumps(
                    {
                        "publicKeyExponent": RUIJIE_RSA_E,
                        "publicKeyModulus": RUIJIE_RSA_N,
                    }
                ).encode("utf-8")
                self.send_raw(200, payload, {"Content-Type": "application/json"})
                return
            if method == "login":
                cipher_hex = form.get("password", "")
                decrypted = ""
                try:
                    c = int(cipher_hex, 16)
                    m = pow(c, int(RUIJIE_RSA_D, 16), int(RUIJIE_RSA_N, 16))
                    decrypted = m.to_bytes((m.bit_length() + 7) // 8, "big").decode("utf-8")
                except Exception:
                    decrypted = ""
                if (
                    form.get("userId") == EXPECTED_USER
                    and form.get("passwordEncrypt") == "true"
                    and form.get("service") == STATE.ruijie_service
                    and decrypted == f"{EXPECTED_PASS}>aa:bb:cc:dd:ee:ff"
                ):
                    idx = f"rj-session-{src_ip}"
                    STATE.ruijie_sessions[idx] = src_ip
                    STATE.allow_ip(src_ip)
                    STATE.record("ruijie_login", ip=src_ip, service=form.get("service"))
                    payload = json.dumps({"result": "success", "userIndex": idx}).encode("utf-8")
                else:
                    payload = json.dumps({"result": "fail", "message": "密码错误"}).encode("utf-8")
                self.send_raw(200, payload, {"Content-Type": "application/json"})
                return
            if method == "logout":
                idx = form.get("userIndex", "")
                ip = STATE.ruijie_sessions.pop(idx, None)
                if ip:
                    STATE.revoke_ip(ip)
                    STATE.record("ruijie_logout", ip=ip, userIndex=idx)
                payload = json.dumps({"result": "success"}).encode("utf-8")
                self.send_raw(200, payload, {"Content-Type": "application/json"})
                return

        self.send_raw(404, b"not found")


class DrcomPort801Handler(BaseHandler):
    """Port 801: Dr.COM ePortal login/logout verifying cross-port cookie, ISP param, and plain MAC."""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = self.query_map()
        src_ip = self.client_address[0]
        if parsed.path != "/eportal/":
            self.send_raw(404, b"not found")
            return
        cb = query.get("callback", "dr1004")
        action = query.get("a")
        if action == "login":
            cookie = self.headers.get("Cookie", "")
            mac = query.get("wlan_user_mac", "")
            valid_mac = len(mac) == 12 and all(ch in "0123456789abcdef" for ch in mac)
            if (
                "drcom_sid=lab-cookie" in cookie
                and query.get("user_account") == f",0,{EXPECTED_USER}@cmcc"
                and query.get("user_password") == EXPECTED_PASS
                and query.get("wlan_user_ip") == src_ip
                and valid_mac
            ):
                STATE.allow_ip(src_ip)
                STATE.record("drcom_login", ip=src_ip, mac=mac, cookie=cookie)
                body = (
                    f'{cb}({{"result":"1","msg":"'.encode("ascii")
                    + "认证成功".encode("gbk")
                    + b'"})'
                )
                self.send_raw(200, body)
            else:
                body = (
                    f'{cb}({{"result":"0","ret_code":1,"msg":"'.encode("ascii")
                    + "认证失败".encode("gbk")
                    + b'"})'
                )
                self.send_raw(200, body)
            return
        if action == "logout":
            STATE.revoke_ip(src_ip)
            STATE.record("drcom_logout", ip=src_ip)
            self.send_raw(200, f'{cb}({{"result":"1"}})'.encode("ascii"))
            return
        self.send_raw(404, b"not found")


class AdminHandler(BaseHandler):
    """Loopback-only port 8090: test harness control and kernel nftables state inspection."""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/admin/state":
            payload = json.dumps(
                {
                    "active_ips": STATE.active_ips(),
                    "intercept_mode": STATE.intercept_mode,
                    "session_timeout": STATE.session_timeout,
                    "events": STATE.events,
                }
            ).encode("utf-8")
            self.send_raw(200, payload, {"Content-Type": "application/json"})
            return
        self.send_raw(404, b"not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/admin/config":
            length = int(self.headers.get("Content-Length", "0"))
            cfg = json.loads(self.rfile.read(length).decode("utf-8"))
            if "intercept_mode" in cfg:
                STATE.intercept_mode = cfg["intercept_mode"]
            if "session_timeout" in cfg:
                STATE.session_timeout = int(cfg["session_timeout"])
            if cfg.get("flush_active"):
                for ip in STATE.active_ips():
                    STATE.revoke_ip(ip)
            self.send_raw(200, b'{"ok":true}', {"Content-Type": "application/json"})
            return
        self.send_raw(404, b"not found")


def serve(addr: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(addr, handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> None:
    STATE.init_nft()
    servers = [
        serve(("0.0.0.0", 8080), CaptiveHandler),
        serve((PORTAL_IP, 80), PortalPort80Handler),
        serve((PORTAL_IP, 801), DrcomPort801Handler),
        serve(("127.0.0.1", 8090), AdminHandler),
    ]
    print("portal_ac ready", flush=True)
    threading.Event().wait()
    for s in servers:
        s.shutdown()


if __name__ == "__main__":
    main()
