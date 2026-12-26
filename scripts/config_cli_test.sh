#!/usr/bin/env bash
#
# End-to-end checks for the `config` subcommand.
#
# Usage:
#   scripts/config_cli_test.sh [PATH_TO_LANDSCAPE_WEBSERVER]
#
# The binary defaults to target/debug/landscape-webserver (overridable with the
# first argument or the BIN environment variable). The script only exercises the
# `config` subcommand. Import preflight uses in-memory SQLite, leaving the
# live database, eBPF and network untouched.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BIN="${1:-${BIN:-$REPO_ROOT/target/debug/landscape-webserver}}"
if [[ "$BIN" != /* ]]; then
  BIN="$REPO_ROOT/$BIN"
fi

if [[ ! -x "$BIN" ]]; then
  echo "error: binary not found or not executable: $BIN" >&2
  echo "build it first, e.g.: cargo build -p landscape-webserver" >&2
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/landscape-config-cli.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0

ok()  { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n      %s\n' "$1" "${2:-}"; }

# Needles may contain newlines ($'...\n...') to match consecutive lines.
# Bash substring matching is used because `grep -F` treats every newline in the
# pattern as a separate alternative, which would turn a multi-line needle into
# an any-line match.
assert_has() {
  local name="$1" out="$2"; shift 2
  local missing=""
  for needle in "$@"; do
    [[ "$out" == *"$needle"* ]] || missing="$missing [${needle//$'\n'/\\n}]"
  done
  if [[ -z "$missing" ]]; then ok "$name"; else bad "$name" "missing:$missing"; fi
}

assert_not_has() {
  local name="$1" out="$2"; shift 2
  local present=""
  for needle in "$@"; do
    [[ "$out" == *"$needle"* ]] && present="$present [${needle//$'\n'/\\n}]"
  done
  if [[ -z "$present" ]]; then ok "$name"; else bad "$name" "unexpected:$present"; fi
}

# Select one [[ifaces]] table by name regardless of field order. Other tables
# (notably [[lan_networks]]) can contain the same name.
iface_config() {
  awk -v expected="name = \"$1\"" '
    /^\[/ {
      if (found) exit
      in_iface = ($0 == "[[ifaces]]")
      block = ""
    }
    in_iface {
      block = block $0 ORS
      if ($0 == expected) found = 1
    }
    END { if (found) printf "%s", block }
  ' <<<"$OUT"
}

# run <name> <expected_exit> <args...>: stores combined output in OUT and the
# exit code in RC.
run() {
  local name="$1" expect="$2"; shift 2
  OUT="$("$BIN" config "$@" 2>&1)"; RC=$?
  if [[ "$RC" -eq "$expect" ]]; then
    ok "$name (exit=$RC)"
  else
    bad "$name" "exit=$RC expected=$expect :: $(head -n1 <<<"$OUT")"
  fi
}

echo "binary:  $BIN"
echo "workdir: $WORK"

echo "== help =="
run "help" 0 --help
assert_has "help lists flags" "$OUT" \
  "--external-iface" "--wan-mode" "--lan-name" "--lan-vid" "--pppoe-username" "--pppd-plugin" "--lan-dhcp-range" "--enable"
assert_not_has "help hides legacy LAN alias" "$OUT" "--lan-iface"
assert_has "help lists VLAN and IPv6 flags" "$OUT" "--wan-vid" "--wan-pcp" "--wan-pd" \
  "--wan-pd-len" "--wan-pd-mac" "--lan-tagged-member" "--lan-ipv6"

echo "== generation =="
run "external interfaces" 0 --external-iface trunk0 --external-iface trunk1 --stdout
for iface in trunk0 trunk1; do
  assert_has "external: $iface" "$(iface_config "$iface")" 'lifecycle = "external"' 'zone_type = "undefined"'
done
assert_not_has "external: no WAN or LAN" "$OUT" '[[wan_links]]' '[[lan_networks]]'

run "legacy --lan-iface" 0 --lan-iface br_lan --stdout
assert_has "legacy --lan-iface: bridge" "$OUT" 'name = "br_lan"' \
  $'[lan_networks.mode]\nt = "interface"\niface_name = "br_lan"\ncreate_bridge = true'

run "dhcp" 0 --wan-iface eth0 --lan-name br_lan --wan-mode dhcp --stdout
assert_has "dhcp: wan iface" "$(iface_config eth0)" 'zone_type = "wan"'
assert_has "dhcp: lan bridge" "$OUT" '[[lan_networks]]' 'name = "br_lan"' \
  $'[lan_networks.mode]\nt = "interface"\niface_name = "br_lan"\ncreate_bridge = true'
assert_not_has "dhcp: no legacy bridge iface" "$(iface_config br_lan)" '[[ifaces]]'
assert_has "dhcp: client model" "$OUT" 't = "dhcp_client"'
assert_has "dhcp: dhcp server" "$OUT" '[[dhcpv4_services]]' 'server_ip_addr = "192.168.5.1"'
assert_has "dhcp: base services" "$OUT" '[wan_links.nat.tcp_range]' '[[route_wans]]' 'enable_routing = true'
assert_not_has "dhcp: no mss-clamp" "$OUT" 'clamp_size'

run "static" 0 --wan-iface eth0 --lan-name br_lan --wan-mode static \
  --wan-ip 203.0.113.2/24 --wan-gateway 203.0.113.1 --wan-ipv6 2001:db8::2 --stdout
assert_has "static: model" "$OUT" \
  't = "static"' 'ipv4 = "203.0.113.2"' 'ipv4_mask = 24' 'default_router_ip = "203.0.113.1"'
assert_has "static: ipv6" "$OUT" 'ipv6 = "2001:db8::2"'
assert_not_has "static: no mss-clamp" "$OUT" 'clamp_size'

run "pppoe" 0 --wan-iface eth0 --lan-name br_lan --wan-mode pppoe \
  --pppoe-username u --pppoe-password p --pppoe-ac-name ac --stdout
assert_has "pppoe: model" "$OUT" \
  't = "pppoe_native"' 'username = "u"' 'password = "p"' 'ac_name = "ac"' 'requested_mru = 1492'
assert_has "pppoe: mss-clamp on wan" "$OUT" 'clamp_size = 1492'
assert_not_has "pppoe: no pppd block" "$OUT" 't = "pppd"'

run "pppoe custom mtu" 0 --wan-iface eth0 --wan-mode pppoe \
  --pppoe-username u --pppoe-password p --pppoe-mtu 1480 --stdout
assert_has "pppoe: custom mtu preserved" "$OUT" 'requested_mru = 1480'

run "pppd" 0 --wan-iface eth0 --lan-name br_lan --wan-mode pppd \
  --pppoe-username u --pppoe-password p --pppd-iface ppp9 --pppd-plugin pppoe --stdout
assert_has "pppd: service block" "$OUT" \
  '[[wan_links]]' 't = "pppd"' 'attach_iface_name = "eth0"' 'ppp_iface_name = "ppp9"' 'peer_id = "u"' 'plugin = "pppoe"'
assert_has "pppd: wan services bound to ppp iface" "$OUT" \
  'clamp_size = 1492' $'[[route_wans]]\niface_name = "ppp9"'
assert_not_has "pppd: no ipconfigs" "$OUT" 't = "static"' 't = "dhcp_client"'

run "none" 0 --wan-mode none --lan-name br_lan --stdout
assert_not_has "none: no wan iface/services" "$OUT" \
  'zone_type = "wan"' '[[wan_links]]' '[[route_wans]]'
assert_has "none: route-lan kept" "$OUT" 'enable_routing = true'

echo "== auth =="
run "admin creds" 0 --wan-iface eth0 --lan-name br_lan \
  --admin-user admin --admin-pass secret --stdout
assert_has "auth: written to hashed users" "$OUT" '[[users]]' 'username = "admin"' 'password_hash = "$argon2id$'
assert_not_has "auth: no plaintext password" "$OUT" 'admin_pass = "secret"'
run "admin pass only" 0 --wan-iface eth0 --lan-name br_lan --admin-pass secret --stdout
assert_has "auth: default root hashed user" "$OUT" '[[users]]' 'username = "root"' 'password_hash = "$argon2id$'
assert_not_has "auth: no plaintext config auth" "$OUT" 'admin_user' 'admin_pass'

echo "== wan-only =="
run "wan-only static" 0 --wan-iface eth0 --wan-mode static \
  --wan-ip 203.0.113.2/24 --wan-gateway 203.0.113.1 \
  --static-nat 22:22 --static-nat 6443:16443 --stdout
assert_has "wan-only: wan iface" "$(iface_config eth0)" 'zone_type = "wan"'
assert_has "wan-only: static model" "$OUT" 't = "static"' 'ipv4 = "203.0.113.2"'
assert_not_has "wan-only: no lan bridge" "$OUT" '[[lan_networks]]' '[[lan_network_members]]' 'zone_type = "lan"'
assert_not_has "wan-only: no lan services" "$OUT" 'enable_routing = true' '[[dhcpv4_services]]'
assert_has "wan-only: wan services" "$OUT" '[wan_links.nat.tcp_range]' '[[route_wans]]'
assert_has "wan-only: static nat" "$OUT" \
  '[[static_nat_mappings_v4]]' 't = "local"' 'wan_port = 22' 'lan_port = 22' \
  'wan_port = 6443' 'lan_port = 16443'

run "wan-only dhcp" 0 --wan-iface eth0 --wan-mode dhcp --stdout
assert_has "wan-only dhcp: client model" "$OUT" 't = "dhcp_client"' 'name = "eth0"'
assert_not_has "wan-only dhcp: no lan" "$OUT" \
  '[[lan_networks]]' '[[lan_network_members]]' '[[dhcpv4_services]]' '[[static_nat_mappings_v4]]'

run "lan member" 0 --wan-iface eth0 --lan-name br_lan --lan-member eth1 --lan-member eth2 --stdout
# The LAN ID is generated on each run. Members and DHCP must reference that same ID.
lan_id=$(sed -n '/^\[\[lan_networks\]\]$/{n;s/^id = "\([^"]\+\)"$/\1/p;}' <<<"$OUT")
printf -v dhcp_binding '[[dhcpv4_services]]\nlan_network_id = "%s"' "$lan_id"
assert_has "lan member: DHCP binding" "$OUT" "$dhcp_binding"
for member in eth1 eth2; do
  assert_has "lan member: $member" "$(iface_config "$member")" 'lifecycle = "external"' 'zone_type = "lan"'
  printf -v binding '[[lan_network_members]]\nlan_network_id = "%s"\niface_name = "%s"\ntagged = false' \
    "$lan_id" "$member"
  assert_has "lan member: $member binding" "$OUT" "$binding"
done
assert_not_has "lan member: no legacy controller" "$OUT" 'controller_name'

run "VLAN filtering" 0 --lan-name Home --lan-vid 10 --lan-member lan0 --stdout
assert_has "VLAN filtering: network" "$OUT" 'name = "Home"' \
  $'[lan_networks.mode]\nt = "vlan_filtering"\nvid = 10\npcp = 0'
assert_not_has "VLAN filtering: no dedicated bridge" "$OUT" 'create_bridge'
run "invalid LAN VID" 1 --lan-name Home --lan-vid 4095 --stdout
assert_has "invalid LAN VID message" "$OUT" '--lan-vid' '1 and 4094'

run "tagged dual-stack deployment" 0 --wan-iface wan0 --wan-mode static \
  --wan-ip 198.51.100.2/24 --wan-gateway 198.51.100.1 --wan-vid 41 --wan-pcp 3 \
  --wan-pd --wan-pd-len 56 --wan-pd-mac 02:00:00:00:00:41 --lan-name Home --lan-vid 10 \
  --lan-member lan0 --lan-tagged-member lan1 --lan-ipv6 slaac --stdout
assert_has "WAN tag and PD" "$OUT" $'[wan_links.vlan]\nt = "single"\nvid = 41\npcp = 3' \
  $'[wan_links.session.pd]\nenable = true\ndefault_router = true' 'mac = "02:00:00:00:00:41"' 'expected_pd_len = 56'
assert_has "LAN members and delegated prefix" "$OUT" $'iface_name = "lan0"\ntagged = false' \
  $'iface_name = "lan1"\ntagged = true' 'mode = "slaac"' 'expected_pd_len_snapshot = 56' 'pool_index = 1'

run "PD only" 0 --wan-iface wan0 --wan-mode none --wan-pd --no-wan-default-route --stdout
assert_has "PD without default route" "$OUT" $'[wan_links.session.pd]\nenable = true\ndefault_router = false'
run "absent sides ignore VLAN and IPv6 flags" 0 --wan-pcp 5 --wan-pd-len 56 \
  --lan-tagged-member lan0 --lan-ipv6 slaac --stdout
assert_not_has "absent sides: no links or networks" "$OUT" '[[wan_links]]' '[[lan_networks]]' '[[lan_ipv6s]]'

run "dhcp explicit mss" 0 --wan-iface eth0 --lan-name br_lan --enable mss-clamp --stdout
assert_has "dhcp explicit mss-clamp" "$OUT" 'clamp_size = 1492'

run "disable defaults" 0 --wan-iface eth0 --lan-name br_lan --disable nat,route-wan,route-lan --stdout
assert_not_has "disable strips defaults" "$OUT" '[wan_links.nat.tcp_range]' '[[route_wans]]' 'enable_routing = true'

run "firewall enable" 0 --wan-iface eth0 --lan-name br_lan --enable firewall --stdout
assert_has "firewall enable" "$OUT" $'[wan_links.firewall]\nenable = true'
assert_not_has "time inherits system default" "$OUT" $'[config.time]\nenabled ='

run "time without interfaces" 0 --enable time --stdout
assert_has "time enabled" "$OUT" $'[config.time]\nenabled = true'
run "disable firewall and time" 0 --wan-iface wan0 --disable firewall,time --stdout
assert_has "firewall and time disabled" "$OUT" \
  $'[wan_links.firewall]\nenable = false' $'[config.time]\nenabled = false'

run "custom dhcp range+lease" 0 --wan-iface eth0 --lan-name br_lan --lan-ip 10.0.0.1/24 \
  --lan-dhcp-range 10.0.0.50-10.0.0.90 --lan-dhcp-lease 7200 --stdout
assert_has "custom dhcp" "$OUT" \
  'ip_range_start = "10.0.0.50"' 'ip_range_end = "10.0.0.90"' 'address_lease_time = 7200'

echo "== file output =="
run "write dir" 0 --wan-iface eth0 --lan-name br_lan --dir "$WORK"
FILE="$WORK/landscape_init.toml"
if [[ -f "$FILE" ]]; then ok "file created"; else bad "file created" "missing $FILE"; fi

PERM="$(stat -c '%a' "$FILE" 2>/dev/null || echo '?')"
if [[ "$PERM" == "600" ]]; then
  ok "file perms 600"
else
  bad "file perms 600" "got $PERM"
fi

if command -v python3 >/dev/null 2>&1 && python3 -c 'import tomllib' >/dev/null 2>&1; then
  if python3 -c "import tomllib; tomllib.load(open('$FILE','rb'))" 2>/dev/null; then
    ok "file is valid TOML"
  else
    bad "file is valid TOML"
  fi
else
  echo "SKIP  file is valid TOML (python3 tomllib unavailable)"
fi

run "re-write without force" 1 --wan-iface eth0 --lan-name br_lan --dir "$WORK"
assert_has "re-write error message" "$OUT" "already exists" "--force"
run "re-write with force" 0 --wan-iface eth0 --lan-name br_lan --dir "$WORK" --force

echo "== import preflight =="
run "preflight: invalid member" 1 --lan-name br_lan --lan-member lo --stdout
assert_has "preflight: indexed member error" "$OUT" 'lan_network_members[0]' 'lo'

# Each side is valid alone, but a LAN bridge cannot own the WAN interface.
conflict=(--wan-iface eth0 --lan-name eth0)
"$BIN" config "${conflict[@]}" --stdout >"$WORK/stdout" 2>"$WORK/stderr"
RC=$?
if [[ $RC -eq 1 && ! -s "$WORK/stdout" ]]; then
  ok "preflight: rejected snapshot emits no TOML"
else
  bad "preflight: expected exit 1 and empty stdout" "exit=$RC"
fi
assert_has "preflight: conflict reported on stderr" "$(<"$WORK/stderr")" "Invalid init config" "eth0"
cp "$FILE" "$WORK/original.toml"
run "preflight: force cannot bypass validation" 1 "${conflict[@]}" --dir "$WORK" --force
if cmp -s "$WORK/original.toml" "$FILE"; then
  ok "preflight: original file preserved"
else
  bad "preflight: original file changed"
fi

echo "== silent ignore (absent side) =="
run "lan-only via omitted wan-iface" 0 --lan-name br_lan --stdout
assert_not_has "lan-only: no wan side" "$OUT" 'zone_type = "wan"' '[[wan_links]]' '[[route_wans]]'
assert_has "lan-only: route-lan kept" "$OUT" 'enable_routing = true'
run "lan without dhcp" 0 --lan-name Home --no-lan-dhcp --stdout
assert_has "lan without dhcp: network kept" "$OUT" '[[lan_networks]]'
assert_not_has "lan without dhcp: no server" "$OUT" '[[dhcpv4_services]]'
run "empty config" 0 --stdout
assert_has "empty: version kept" "$OUT" 'version ='
assert_not_has "empty: nothing generated" "$OUT" \
  '[[ifaces]]' '[[wan_links]]' '[[lan_networks]]' '[[lan_network_members]]' '[[dhcpv4_services]]'
run "wan-only with lan-member" 0 --wan-iface eth0 --lan-member eth1 --stdout
assert_not_has "wan-only: lan-member ignored" "$OUT" 'name = "eth1"' '[[lan_networks]]' '[[lan_network_members]]'
run "wan-only with lan dhcp range" 0 --wan-iface eth0 --lan-dhcp-range 192.168.5.10 --stdout
assert_not_has "wan-only: dhcp flags ignored" "$OUT" '[[dhcpv4_services]]'
run "lan service with wan-only" 0 --wan-iface eth0 --enable route-lan --stdout
assert_not_has "wan-only: route-lan stripped" "$OUT" 'enable_routing = true'
run "static-nat without wan" 0 --lan-name br_lan --static-nat 22:22 --stdout
assert_not_has "no wan: static-nat ignored" "$OUT" '[[static_nat_mappings_v4]]'
run "wan service with lan-only" 0 --lan-name br_lan --enable route-wan --stdout
assert_not_has "lan-only: route-wan stripped" "$OUT" '[[route_wans]]'
run "none with wan iface" 0 --wan-iface eth0 --wan-mode none --lan-name br_lan --stdout
assert_has "none+iface: wan registered" "$OUT" 'name = "eth0"' 'zone_type = "wan"' '[wan_links.nat.tcp_range]' '[[route_wans]]'
assert_not_has "none+iface: no address config" "$OUT" 't = "dhcp_client"' 't = "static"' 't = "ipcp"'

echo "== validation errors =="
run "invalid WAN name" 1 --wan-iface lo --stdout
assert_has "reserved WAN interface" "$OUT" "Invalid or reserved WAN interface" "lo"
run "static gateway equals WAN address" 1 --wan-iface wan0 --wan-mode static \
  --wan-ip 192.0.2.1/24 --wan-gateway 192.0.2.1 --stdout
assert_has "static gateway collision" "$OUT" "must differ from its gateway"
run "WAN uses LAN address" 1 --wan-iface wan0 --wan-mode static \
  --wan-ip 192.168.5.1/24 --wan-gateway 192.168.5.2 --lan-name Home --stdout
assert_has "duplicate WAN and LAN address" "$OUT" "192.168.5.1" "also assigned to a LAN"
pppd_args=(--wan-iface wan0 --wan-mode pppd --pppoe-username u --pppoe-password p --stdout)
run "reserved PPP name" 1 "${pppd_args[@]}" --pppd-iface ld_sw
assert_has "reserved PPP interface" "$OUT" "Invalid or reserved PPPoE interface" "ld_sw"
run "PPP as LAN bridge" 1 "${pppd_args[@]}" --lan-name ppp0
assert_has "PPP bridge conflict" "$OUT" "ppp0" "conflicts with an existing interface"
run "PPP as LAN member" 1 "${pppd_args[@]}" --lan-name Home --lan-member ppp0
assert_has "PPP member conflict" "$OUT" "ppp0" "conflicts with an existing interface"
run "PPP as tagged member" 1 "${pppd_args[@]}" --lan-name Home --lan-vid 10 --lan-tagged-member ppp0
assert_has "PPP tagged member conflict" "$OUT" "ppp0" "conflicts with an existing interface"
run "PPP as VLAN display name" 0 "${pppd_args[@]}" --lan-name ppp0 --lan-vid 10
run "pool includes gateway" 1 --lan-name Home --lan-ip 10.0.0.254/24 --lan-dhcp-range 10.0.0.100 --stdout
assert_has "pool includes gateway message" "$OUT" "must exclude" "10.0.0.254"
run "default pool below gateway" 0 --lan-name Home --lan-ip 10.0.0.254/24 --stdout
assert_has "pool ends at gateway" "$OUT" 'ip_range_end = "10.0.0.254"'
run "static flags without WAN" 0 --lan-name Home --wan-ip 192.0.2.2/24 --wan-gateway 192.0.2.1 --wan-ipv6 2001:db8::2 --stdout
run "DHCP flags without LAN" 0 --wan-iface wan0 --no-lan-dhcp --lan-dhcp-range 10.0.0.100 --lan-dhcp-lease 3600 --stdout
run "DHCP WAN with static address" 1 --wan-iface wan0 --wan-ip 192.0.2.2/24 --stdout
assert_has "static address mode message" "$OUT" "--wan-ip requires --wan-mode static"
run "disabled DHCP with range" 1 --lan-name Home --no-lan-dhcp --lan-dhcp-range 10.0.0.100 --stdout
assert_has "disabled DHCP range message" "$OUT" "--lan-dhcp-range" "--no-lan-dhcp"
run "disabled DHCP with lease" 1 --lan-name Home --no-lan-dhcp --lan-dhcp-lease 3600 --stdout
assert_has "disabled DHCP lease message" "$OUT" "--lan-dhcp-lease" "--no-lan-dhcp"
run "PCP without VID" 1 --wan-iface wan0 --wan-pcp 0 --stdout
assert_has "PCP requires VID" "$OUT" "--wan-pcp" "--wan-vid"
run "pppd VLAN" 1 --wan-iface wan0 --wan-mode pppd --pppoe-username u --pppoe-password p --wan-vid 41 --stdout
assert_has "pppd VLAN error" "$OUT" "VLAN" "PPPD"
run "untagged and tagged" 1 --lan-name Home --lan-vid 10 --lan-member lan0 --lan-tagged-member lan0 --stdout
assert_has "member conflict" "$OUT" "--lan-member" "--lan-tagged-member"
run "PD length without PD" 1 --wan-iface wan0 --wan-pd-len 56 --stdout
assert_has "PD length requires PD" "$OUT" "--wan-pd-len requires --wan-pd"
run "PD MAC without PD" 1 --wan-iface wan0 --wan-pd-mac 02:00:00:00:00:41 --stdout
assert_has "PD MAC requires PD" "$OUT" "--wan-pd-mac requires --wan-pd"
run "SLAAC without PD" 1 --wan-iface wan0 --lan-name Home --lan-ipv6 slaac --stdout
assert_has "SLAAC requires PD" "$OUT" "--lan-ipv6 slaac" "--wan-pd"
run "SLAAC with /64" 1 --wan-iface wan0 --wan-pd --wan-pd-len 64 --lan-name Home --lan-ipv6 slaac --stdout
assert_has "SLAAC prefix capacity" "$OUT" "--wan-pd-len" "56-63"
run "lan ip without dhcp" 1 --lan-name Home --lan-ip 192.0.2.1/24 --no-lan-dhcp --stdout
assert_has "lan ip without dhcp error" "$OUT" "--lan-ip" "--no-lan-dhcp"
run "empty admin-user" 1 --wan-iface eth0 --lan-name br_lan --admin-user ""
assert_has "empty admin-user msg" "$OUT" "must not be empty"
run "invalid static-nat" 1 --wan-iface eth0 --static-nat 22
assert_has "invalid static-nat msg" "$OUT" "invalid static NAT mapping"
run "zero static-nat port" 1 --wan-iface eth0 --static-nat 0:22
assert_has "zero static-nat port msg" "$OUT" "invalid static NAT configuration"
run "duplicate static-nat port" 1 --wan-iface eth0 --static-nat 22:22 --static-nat 22:8080
assert_has "duplicate static-nat port msg" "$OUT" "invalid static NAT configuration"
run "static-nat in nat dynamic range" 1 --wan-iface eth0 --static-nat 40000:22
assert_has "static-nat in nat dynamic range msg" "$OUT" "overlaps with dynamic"
run "static-nat dynamic range ok without nat service" 0 --wan-iface eth0 --disable nat --static-nat 40000:22 --stdout
assert_has "no nat: mapping kept" "$OUT" '[[static_nat_mappings_v4]]' 'wan_port = 40000'
assert_not_has "no nat: service absent" "$OUT" '[wan_links.nat.tcp_range]'
run "static missing ip" 1 --wan-iface eth0 --lan-name br_lan --wan-mode static
assert_has "static missing ip msg" "$OUT" "--wan-ip is required"
run "static missing gateway" 1 --wan-iface eth0 --lan-name br_lan --wan-mode static --wan-ip 1.2.3.4/24
assert_has "static missing gw msg" "$OUT" "--wan-gateway is required"
run "pppoe missing creds" 1 --wan-iface eth0 --lan-name br_lan --wan-mode pppoe
assert_has "pppoe creds msg" "$OUT" "--pppoe-username"
run "pppoe mtu overflow" 1 --wan-iface eth0 --wan-mode pppoe \
  --pppoe-username u --pppoe-password p --pppoe-mtu 70000 --stdout
assert_has "pppoe mtu error" "$OUT" "--pppoe-mtu" "576" "1492" "70000"
run "unknown service" 1 --wan-iface eth0 --lan-name br_lan --enable dns
assert_has "unknown service msg" "$OUT" "unknown service 'dns'"
run "conflicting service" 1 --wan-iface eth0 --lan-name br_lan --enable nat --disable nat
assert_has "conflicting service msg" "$OUT" "both --enable and --disable"
run "wan service with lan-only mode none" 0 --wan-mode none --lan-name br_lan --enable route-wan --stdout
assert_not_has "mode none: route-wan stripped" "$OUT" '[[route_wans]]'
run "external conflicts with member" 1 --lan-name Home --lan-vid 10 --lan-member lan0 --external-iface lan0 --stdout
assert_has "external conflict msg" "$OUT" "--external-iface 'lan0'" "already assigned"
run "reserved external interface" 1 --external-iface ld_sw.10 --stdout
assert_has "reserved external msg" "$OUT" "ld_sw.10" "--external-iface"
run "member equals wan" 1 --wan-iface eth0 --lan-name br_lan --lan-member eth0
assert_has "member equals wan msg" "$OUT" "must differ from --wan-iface"
run "invalid cidr" 1 --wan-iface eth0 --lan-name br_lan --wan-mode static --wan-ip 1.2.3.4 --wan-gateway 1.2.3.1
assert_has "invalid cidr msg" "$OUT" "invalid CIDR"
run "invalid dhcp range" 1 --wan-iface eth0 --lan-name br_lan --lan-dhcp-range 192.168.5.200-192.168.5.10
assert_has "invalid dhcp range msg" "$OUT" "invalid DHCP configuration"
run "bad enum" 2 --wan-iface eth0 --lan-name br_lan --wan-mode bogus
assert_has "bad enum msg" "$OUT" "invalid value"

echo
echo "TOTAL: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" -eq 0 ]]
