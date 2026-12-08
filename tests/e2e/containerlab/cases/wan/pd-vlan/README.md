# wan/pd-vlan

Verifies native eBPF single-VLAN (`vid = 41`) combined with DHCPv6-PD
(`ipv6pd_client` receiving over `WanCtrlHub`), VLAN IPv6 `gateway_ns`,
LAN→WAN IPv6 forwarding, and kernel neighbor cleanup on teardown — with **no**
kernel `wan0.41` VLAN device on the router.
