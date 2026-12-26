"""End-to-end verification of WAN Portal modes against a real nftables data-plane AC."""

import json
import os
import subprocess
import sys
import time

router, client, portal, api_script = sys.argv[1:]
probe_url = "http://probe.test/ok"
probe_204_url = "http://probe.test/generate_204"
login_url = "http://portal.test/login"
credentials = {
    "username": os.environ["LANDSCAPE_LAB_PORTAL_USER"],
    "password": os.environ["LANDSCAPE_LAB_PORTAL_PASSWORD"],
}


def command(*args, body=None):
    return subprocess.run(
        args, input=body, text=True, stdout=subprocess.PIPE, timeout=12, check=True
    ).stdout


def api(path, update=None, method="PUT"):
    args = ["bash", api_script, router, "services/" + path]
    if update is not None:
        args.extend(["-X", method, "--json", "@-"])
    elif method == "DELETE":
        args.extend(["-X", "DELETE"])
    result = command(*args, body=None if update is None else json.dumps(update))
    return json.loads(result)["data"]


def portal_state():
    out = command(
        "docker", "exec", portal, "curl", "--noproxy", "*", "-fsS",
        "http://127.0.0.1:8090/admin/state",
    )
    return json.loads(out)


def portal_configure(**kwargs):
    command(
        "docker", "exec", "-i", portal, "curl", "--noproxy", "*", "-fsS",
        "-X", "POST", "-H", "Content-Type: application/json",
        "--data-binary", "@-", "http://127.0.0.1:8090/admin/config",
        body=json.dumps(kwargs),
    )


def wait_for(label, check, timeout=25):
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        try:
            result = check()
            if result:
                print(f"PASS {label}", flush=True)
                return result
            last_error = None
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            last_error = exc
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"Timed out waiting for {label} (last_error={last_error!r}). "
                f"WAN runtime: {runtime()}, AC state: {portal_state()}"
            )
        time.sleep(0.5)


def runtime():
    return api(path + "/runtime-status")


def event_count(kind):
    return sum(1 for e in portal_state()["events"] if e["kind"] == kind)


def wan_mac_plain():
    data = json.loads(command("docker", "exec", router, "ip", "-j", "link", "show", "dev", "wan0"))
    return data[0]["address"].replace(":", "").lower()


def lease():
    data = command("docker", "exec", router, "ip", "-4", "-j", "addr", "show", "dev", "wan0")
    pool = {f"198.51.100.{n}" for n in range(50, 61)}
    for interface in json.loads(data):
        for address in interface["addr_info"]:
            if address["local"] in pool:
                return address["local"]
    return None


def on_link_route():
    # Use an unused peer outside the DHCP pool. A successful request to the
    # gateway itself cannot distinguish a connected route from a default.
    chain = link["link_chain_id"]
    route, = json.loads(command(
        "docker", "exec", router, "ip", "-j", "-N", "-4", "route", "get",
        "198.51.100.200", "from", wan_ip, "oif", "wan0", "mark", hex(0x02000000 | chain),
    ))
    return (
        route.get("table") == str(10000 + chain)
        and route.get("dev") == "wan0"
        and "gateway" not in route
    )


def lan_access(expect_html=False):
    # Resolve only on the LAN peer; Landscape must resolve via upstream DHCP DNS.
    result = command(
        "docker", "exec", client, "curl", "--noproxy", "*", "-sS", "--max-time", "4",
        "--resolve", "probe.test:80:203.0.113.2", "-w", "\n%{http_code} %{redirect_url}", probe_url,
    )
    body, status = result.rsplit("\n", 1)
    if status.strip() == "200" and body.strip() == "landscape-wan-ok":
        return True
    if not expect_html and status.startswith("302 " + login_url + "?"):
        return False
    if expect_html and status.strip() == "200" and "index.jsp?" in body:
        return False
    raise RuntimeError(f"Unexpected LAN response: {status}, {body[:120]}")


def intercepted(expect_html=False):
    return wan_ip not in portal_state()["active_ips"] and not lan_access(expect_html)


def online():
    return (
        wan_ip in portal_state()["active_ips"]
        and runtime()["portal"] == "online"
        and lan_access()
    )


link, = api("wan-links")
path = "wan-links/" + link["id"]
wan_ip = wait_for("DHCPv4 lease from Portal AC", lease)
wait_for("marked Portal traffic reaches on-link peers without a gateway", on_link_route)
wait_for(
    "Portal AC upstream DNS published on the WAN",
    lambda: runtime()["upstream_dns"]["ipv4"] == ["198.51.100.1"],
)
wait_for(
    f"initial kernel DNAT redirect for WAN {wan_ip}",
    intercepted,
    15,
)

# ---------------------------------------------------------------------------
# Phase 1: Generic HTTP mode (302 extract, form login, nftables expiry, reload, logout)
# ---------------------------------------------------------------------------
http_profile = api("portal-profiles", {
    "name": "Generic HTTP lab",
    "config": {
        "t": "http",
        "probe": {
            "request": {"method": "GET", "url": probe_url},
            "online": {"t": "body_contains", "text": "landscape-wan-ok"},
            "login_required": {"t": "status", "code": 302},
            "extract": {"dst": {"t": "location_query", "key": "dst"}},
        },
        "login": [{
            "name": "login",
            "request": {
                "method": "POST",
                "url": login_url,
                "body": {
                    "t": "form",
                    "fields": {
                        "username": "${username}",
                        "password": "${password}",
                        "dst": "${probe.dst}",
                    },
                },
            },
            "expect": {"t": "status", "code": 200},
        }],
        "logout": {"name": "logout", "request": {"method": "GET", "url": "http://portal.test/logout"}},
    },
}, "POST")
http_profile_path = "portal-profiles/" + http_profile["id"]
assert "credentials" not in api(http_profile_path)

portal_configure(intercept_mode="redirect302", session_timeout=8)
config = api(path)
config["portal"] = {
    "enable": True,
    "interval_secs": 14,
    "retry_interval_secs": 2,
    "credentials": credentials,
    "profile_id": http_profile["id"],
}
saved = api(path, config)
assert "password" not in saved["portal"]["credentials"]
assert saved["portal"]["credentials"].get("has_password") is True
wait_for("[HTTP] login allows WAN IP in nftables and forwards LAN", online)
http_logins_before = sum(1 for e in portal_state()["events"] if e["kind"] == "http_login")
wait_for("[HTTP] nftables session timeout restores interception", intercepted, 20)
wait_for(
    "[HTTP] automatic re-login restores LAN forwarding",
    lambda: online()
    and sum(1 for e in portal_state()["events"] if e["kind"] == "http_login") > http_logins_before,
    25,
)

# Modifying a shared profile must log out the old session and reload without editing the WAN.
http_logouts_before = event_count("http_logout")
http_profile["config"]["probe"]["login_required"]["code"] = 307
http_profile = api(http_profile_path, http_profile)
wait_for(
    "[HTTP] profile update logs out and applies new probe",
    lambda: runtime()["portal"] == "retry"
    and intercepted()
    and event_count("http_logout") > http_logouts_before,
    10,
)
http_profile["config"]["probe"]["login_required"]["code"] = 302
api(http_profile_path, http_profile)
wait_for("[HTTP] restoring shared profile reauthenticates WAN", online, 10)
assert api(path)["update_at"] == saved["update_at"]

http_logouts_before = event_count("http_logout")
config = api(path)
config["portal"]["enable"] = False
api(path, config)
wait_for(
    "[HTTP] disabling Portal logs out before expiry",
    lambda: runtime()["portal"] == "stopped"
    and intercepted()
    and event_count("http_logout") > http_logouts_before,
    10,
)

# ---------------------------------------------------------------------------
# Phase 2: Dr.COM ePortal (GBK JSONP + cross-port :80/:801 cookie + params + mac_plain)
# ---------------------------------------------------------------------------
portal_configure(intercept_mode="redirect302", session_timeout=60)
drcom_profile = api("portal-profiles", {
    "name": "Dr.COM GBK JSONP lab",
    "config": {
        "t": "http",
        "params": {"isp": "unicom"},
        "probe": {
            "request": {
                "method": "GET",
                "url": "http://portal.test/drcom/chkstatus",
                "query": {"callback": "dr1002", "v": "${timestamp}"},
            },
            "online": {"t": "json_eq", "path": "/result", "value": 1},
            "login_required": {"t": "json_eq", "path": "/result", "value": 0},
        },
        "login": [{
            "name": "login",
            "request": {
                "method": "GET",
                "url": "http://portal.test:801/eportal/",
                "query": {
                    "c": "Portal",
                    "a": "login",
                    "callback": "dr1004",
                    "user_account": ",0,${username}@${param.isp}",
                    "user_password": "${password}",
                    "wlan_user_ip": "${wan.ipv4}",
                    "wlan_user_mac": "${wan.mac_plain}",
                },
            },
            "expect": {"t": "json_eq", "path": "/msg", "value": "认证成功"},
            "rejected": {"t": "json_eq", "path": "/ret_code", "value": 1},
        }],
        "logout": {
            "name": "logout",
            "request": {
                "method": "GET",
                "url": "http://portal.test:801/eportal/",
                "query": {"c": "Portal", "a": "logout", "wlan_user_ip": "${wan.ipv4}"},
            },
        },
    },
}, "POST")
config = api(path)
config["portal"] = {
    "enable": True,
    "interval_secs": 15,
    "retry_interval_secs": 2,
    "credentials": credentials,
    "params": {"isp": "cmcc"},
    "profile_id": drcom_profile["id"],
}
api(path, config)
wait_for("[Dr.COM] GBK JSONP + cross-port cookie login forwards LAN", online)
expected_mac = wan_mac_plain()
assert any(
    e["kind"] == "drcom_login" and e["mac"] == expected_mac
    for e in portal_state()["events"]
), f"expected drcom_login with router wan0 MAC {expected_mac}"
drcom_logouts_before = event_count("drcom_logout")
config = api(path)
config["portal"]["enable"] = False
api(path, config)
wait_for(
    "[Dr.COM] disabling Portal logs out via port 801",
    lambda: runtime()["portal"] == "stopped"
    and intercepted()
    and event_count("drcom_logout") > drcom_logouts_before,
    10,
)

# ---------------------------------------------------------------------------
# Phase 3: Built-in SRun 4000 (server_ip host override + xencode/HMAC-MD5/SHA1 + logout)
# ---------------------------------------------------------------------------
srun_profile = api("portal-profiles", {
    "name": "SRun 4000 lab",
    "config": {
        "t": "srun4000",
        "url": "http://srun.portal.invalid",
        "ac_id": "2",
        "server_ip": "198.51.100.1",
    },
}, "POST")
config = api(path)
config["portal"] = {
    "enable": True,
    "interval_secs": 15,
    "retry_interval_secs": 2,
    "credentials": credentials,
    "params": {"ac_id": "7"},
    "profile_id": srun_profile["id"],
}
api(path, config)
wait_for("[SRun 4000] server_ip override + xencode login forwards LAN", online)
assert any(
    e["kind"] == "srun_login" and e["host"] == "srun.portal.invalid"
    for e in portal_state()["events"]
)
srun_logouts_before = event_count("srun_logout")
config = api(path)
config["portal"]["enable"] = False
api(path, config)
wait_for(
    "[SRun 4000] disabling Portal logs out",
    lambda: runtime()["portal"] == "stopped"
    and intercepted()
    and event_count("srun_logout") > srun_logouts_before,
    10,
)

# ---------------------------------------------------------------------------
# Phase 4: Built-in Ruijie ePortal (HTML script redirect + pageInfo RSA + userIndex logout)
# ---------------------------------------------------------------------------
portal_configure(intercept_mode="ruijie_html", session_timeout=60, flush_active=True)
assert intercepted(expect_html=True), "expected HTML script redirect for Ruijie mode"
ruijie_profile = api("portal-profiles", {
    "name": "Ruijie ePortal lab",
    "config": {
        "t": "ruijie_eportal",
        "url": "http://portal.test/eportal",
        "probe_url": probe_204_url,
        "service": "default",
        "password_mode": "rsa_with_mac",
    },
}, "POST")
config = api(path)
config["portal"] = {
    "enable": True,
    "interval_secs": 15,
    "retry_interval_secs": 2,
    "credentials": credentials,
    "params": {"service": "campus"},
    "profile_id": ruijie_profile["id"],
}
api(path, config)
wait_for("[Ruijie ePortal] HTML redirect + RSA login forwards LAN", online)
ruijie_logouts_before = event_count("ruijie_logout")
config = api(path)
config["portal"]["enable"] = False
api(path, config)
wait_for(
    "[Ruijie ePortal] disabling Portal logs out via userIndex",
    lambda: runtime()["portal"] == "stopped"
    and intercepted(expect_html=True)
    and event_count("ruijie_logout") > ruijie_logouts_before,
    10,
)

# Clean up detached profiles.
config = api(path)
config["portal"] = {}
api(path, config)
for prof in (http_profile, drcom_profile, srun_profile, ruijie_profile):
    api("portal-profiles/" + prof["id"], method="DELETE")
assert not api("portal-profiles")
print("PASS all detached Portal profiles removed", flush=True)
