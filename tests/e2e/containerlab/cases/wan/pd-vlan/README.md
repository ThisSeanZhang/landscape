# wan/pd-vlan

Verifies native eBPF single-VLAN (`vid = 41`) combined with DHCPv6-PD
(`ipv6pd_client` receiving over `WanCtrlHub`), VLAN IPv6 `gateway_ns`,
LAN→WAN IPv6 forwarding, and kernel neighbor cleanup on teardown — with **no**
kernel `wan0.41` VLAN device on the router.

Run both variants from the repository root.

- `just e2e-wan-pd-vlan` enables VLAN and PD on a running router via the API,
  then disables PD and checks neighbor cleanup.
- `just e2e-wan-pd-vlan-boot` starts the router from CLI settings alone. The WAN
  requests a /56 on VLAN 41. A client on VLAN 10 must receive an address in
  `2001:db8:1000:1::/64` and a default route via RA. A capture on the WAN
  checks that the client's UDP packet carries VID 41 and PCP 3.

The boot variant uses the following options with the router's own binary.

```bash
landscape-webserver config --stdout \
    --disable firewall,time --wan-iface wan0 --wan-mode none --wan-vid 41 --wan-pcp 3 \
    --wan-pd --wan-pd-len 56 --lan-name Home --lan-vid 10 \
    --lan-tagged-member lan0 --lan-ip 192.0.2.1/24 --lan-ipv6 slaac
```

`--wan-mode none` leaves IPv4 off on this WAN. PD still runs. The default PD
client ID persists across restarts of this configuration. Set `--wan-pd-mac`
to a fixed unicast MAC to keep that ID across separate CLI generations.
The first /64 is reserved for WAN, so SLAAC uses the second /64 and requires
an expected PD length of 56–63.
