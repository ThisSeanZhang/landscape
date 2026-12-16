# wan/dhcp-vlan

Verifies native eBPF single-VLAN (`vid = 41`) encapsulation combined with
`dhcp_client` IPv4 acquisition, VLAN gateway ARP, LAN→WAN NAT forwarding, and
unicast T1 lease renewal without creating a kernel `wan0.41` VLAN device.

## What it checks

1. `wan` moves `198.51.100.1/24` onto `eth1.41` and runs `dnsmasq` on `eth1.41`
   with `T1=8s / T2=16s`.
2. `router` dynamically reconfigures `wan0` via the REST API to
   `vlan = { t = "single", vid = 41 }` + `v4.model = { t = "dhcp_client", ... }`
   — verifying live `vlan` updates rebuild the `WanLink` dataplane and create
   **no** kernel `wan0.41` netdev.
3. `wan0` acquires a DHCPv4 lease over VLAN 41 (`DORA`), resolves the gateway
   MAC via VLAN ARP (`WanCtrlHub`), forwards LAN→WAN HTTP traffic via NAT, and
   completes a unicast T1 renew (`DHCPACK(eth1.41)`).
4. `tcpdump -e` on `wan` `eth1` confirms `802.1Q vlan 41` on ARP, DHCP, and
   HTTP frames.
5. A second Ethernet WanLink on the same `wan0` obtains a separate DHCP lease
   over QinQ 100/41. Both routes must coexist. Deleting the second link must
   leave the first address, route and LAN-to-WAN HTTP forwarding intact.
