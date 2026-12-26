set positional-arguments

# List available project tasks
default:
    @just --list

# Run pnpm with the repository's Corepack fallback
pnpm +args:
    bash -c 'source scripts/pnpm_cmd.sh && pnpm_cmd "$@"' -- "$@"

# Install workspace dependencies and generate the TypeScript client
init: (pnpm "install" "--frozen-lockfile") bindings

# Generate the TypeScript client from the backend OpenAPI schema
bindings *args:
    ./gen_ts_bindings.sh "$@"

# Build the Rust workspace
build *args:
    cargo build --workspace "$@"

# Prepare and verify the Linux/eBPF test environment (mounts bpffs if needed)
test-env *args:
    ./scripts/setup_test_env.sh "$@"

# Run the Rust workspace tests
test *args:
    cargo test --workspace "$@"

# Run eBPF integration tests (requires root)
test-bpf *args:
    cargo test -p landscape-ebpf --features bpf-test "$@"

# Build the Web UI bundle
web: (pnpm "--filter" "landscape-webui" "build")

# Format sources or select checks with fmt.sh options
fmt *args:
    ./fmt.sh "$@"

# Run all Containerlab cases in sequence
e2e: e2e-lan e2e-wan-gateway-arp e2e-wan-gateway-ns e2e-wan-dhcp-client e2e-wan-portal e2e-wan-dhcp-vlan e2e-wan-dhcp-qinq e2e-wan-pd-vlan e2e-wan-pd-vlan-boot e2e-wan-shaper e2e-wan-flow-failover e2e-gateway e2e-acme e2e-pppoe e2e-dns-negative-cache e2e-container-flow-egress

# Check active gateway ARP and forwarded IPv4 Ethernet headers on the WAN
e2e-wan-gateway-arp:
    ./tests/e2e/containerlab/cases/wan/gateway-arp/run.sh

# Check active gateway NS and forwarded IPv6 Ethernet headers on the WAN
e2e-wan-gateway-ns:
    ./tests/e2e/containerlab/cases/wan/gateway-ns/run.sh

e2e-wan-dhcp-client:
    ./tests/e2e/containerlab/cases/wan/dhcp-client/run.sh

# Exercise HTTP, Dr.COM, SRun 4000, and Ruijie Portal auth over an nftables AC
e2e-wan-portal:
    ./tests/e2e/containerlab/cases/wan/portal/run.sh

# Verify native eBPF VLAN + WAN DHCPv4 client DORA, gateway ARP, NAT, and T1 renew
e2e-wan-dhcp-vlan:
    ./tests/e2e/containerlab/cases/wan/dhcp-vlan/run.sh

# Verify native eBPF 802.1ad QinQ + WAN DHCPv4 client DORA, gateway ARP, NAT, and T1 renew
e2e-wan-dhcp-qinq:
    ./tests/e2e/containerlab/cases/wan/dhcp-qinq/run.sh

# Verify native eBPF VLAN + DHCPv6-PD, VLAN gateway NS, IPv6 forwarding, and neigh cleanup
e2e-wan-pd-vlan:
    ./tests/e2e/containerlab/cases/wan/pd-vlan/run.sh

# Boot from CLI settings and advertise a delegated prefix on a tagged LAN
e2e-wan-pd-vlan-boot:
    ./tests/e2e/containerlab/cases/wan/pd-vlan/run.sh --boot

# Verify WAN egress CAKE shaper (HTB+cake tree, rate cap, hot teardown on link delete)
e2e-wan-shaper:
    ./tests/e2e/containerlab/cases/wan/shaper/run.sh

# Verify dual-stack flow failover, recovery and disabling health checks
e2e-wan-flow-failover:
    ./tests/e2e/containerlab/cases/wan/flow-failover/run.sh

# Run LAN forwarding, DHCP, IPv6 and multi-LAN cases
e2e-lan: e2e-lan-static e2e-lan-vlan-parent e2e-lan-single-arm e2e-lan-dhcp e2e-lan-dhcp-renew e2e-lan-ipv6 e2e-lan-multi

# Check IPv4 forwarding and NAT with a static client address
e2e-lan-static:
    ./tests/e2e/containerlab/cases/lan/static-forward/run.sh

# Route native and tagged LANs through a WAN VLAN on the same port
e2e-lan-single-arm:
    ./tests/e2e/containerlab/cases/lan/single-arm/run.sh

e2e-lan-single-arm-xdp:
    E2E_LAN_XDP=1 ./tests/e2e/containerlab/cases/lan/single-arm/run.sh

# Check standalone VLAN ownership and unchanged forwarding after rejected API writes
e2e-lan-vlan-parent:
    ./tests/e2e/containerlab/cases/lan/vlan-parent/run.sh

# Acquire a DHCPv4 lease and reach the WAN
e2e-lan-dhcp:
    ./tests/e2e/containerlab/cases/lan/dhcp-acquire/run.sh

# Renew a DHCPv4 lease and verify that the client can still reach the WAN
e2e-lan-dhcp-renew:
    ./tests/e2e/containerlab/cases/lan/dhcp-renew/run.sh

# Check SLAAC, the RA default route and DNS over IPv6
e2e-lan-ipv6:
    ./tests/e2e/containerlab/cases/lan/ipv6/run.sh

# Check shared LAN ports, forwarding, neighbour changes and flow policies
e2e-lan-multi:
    ./tests/e2e/containerlab/cases/lan/multi/run.sh

# Require native XDP on the LAN and WAN veths, then check mixed XDP and TC
e2e-lan-multi-xdp:
    E2E_LAN_XDP=1 ./tests/e2e/containerlab/cases/lan/multi/run.sh
    E2E_LAN_XDP=mixed ./tests/e2e/containerlab/cases/lan/multi/run.sh

# Verify CNAME-to-NODATA caching and recovery through the LAN DNS listener
e2e-dns-negative-cache:
    ./tests/e2e/containerlab/cases/dns/negative-cache/run.sh

# Run all PPPoE cases
e2e-pppoe: e2e-pppoe-xdp e2e-pppoe-native-multi (e2e-pppoe-native-multi "--xdp") (e2e-pppoe-native-multi "--vlan") e2e-pppoe-redial-udp e2e-pppoe-vlan e2e-pppoe-pppd-default-route (e2e-pppoe-pppd-default-route "--address-cycle") (e2e-pppoe-pppd-default-route "--drop-default")

# Check real HTTP/2 DoH connection reuse across a PPPoE mode switch or redial
e2e-pppoe-mode-switch-dns *args:
    ./tests/e2e/containerlab/cases/pppoe/mode-switch-dns/run.sh "$@"

# Check the pppd kernel default and DNS after redial, address loss or a kernel route flush
e2e-pppoe-pppd-default-route *args:
    ./tests/e2e/containerlab/cases/pppoe/pppd-default-route/run.sh "$@"

# Verify native PPPoE sessions sharing a carrier survive independent redials
e2e-pppoe-native-multi *args:
    ./tests/e2e/containerlab/cases/pppoe/native-multi/run.sh "$@"

# Verify dual-stack native PPPoE XDP and cold LAN neighbour forwarding
e2e-pppoe-xdp:
    ./tests/e2e/containerlab/cases/pppoe/xdp/run.sh

# Verify an existing UDP socket recovers after a forced PPPoE redial
e2e-pppoe-redial-udp:
    ./tests/e2e/containerlab/cases/pppoe/redial-udp/run.sh

# Verify native eBPF VLAN + PPPoE dial, UDP NAT forwarding, and forced redial
e2e-pppoe-vlan:
    ./tests/e2e/containerlab/cases/pppoe/vlan/run.sh

# Verify a native container Flow egress target over veth/tproxy
e2e-container-flow-egress:
    ./tests/e2e/containerlab/cases/container/flow-egress/run.sh

# Run all Gateway cases
e2e-gateway: e2e-gateway-rewrite e2e-gateway-sni e2e-gateway-update e2e-gateway-ipv6-tls

# Check HTTPS termination and path rewriting
e2e-gateway-rewrite:
    ./tests/e2e/containerlab/cases/gateway/https-path-rewrite/run.sh

# Verify TLS passthrough by SNI
e2e-gateway-sni:
    ./tests/e2e/containerlab/cases/gateway/sni-passthrough/run.sh

# Switch a running Gateway rule to a new upstream
e2e-gateway-update:
    ./tests/e2e/containerlab/cases/gateway/live-upstream-update/run.sh

# Verify the certificate of a link-local IPv6 upstream
e2e-gateway-ipv6-tls:
    ./tests/e2e/containerlab/cases/gateway/ipv6-upstream-tls/run.sh

# Run all ACME cases
e2e-acme: e2e-acme-dns01

# Issue a base-domain and wildcard certificate through DNS-01
e2e-acme-dns01:
    ./tests/e2e/containerlab/cases/acme/dns-01/run.sh
