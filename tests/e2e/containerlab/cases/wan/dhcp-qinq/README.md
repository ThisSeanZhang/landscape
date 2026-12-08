# wan/dhcp-qinq

Verifies native eBPF 802.1ad QinQ (`outer_tpid = 0x88a8`, `s_vid = 100`,
`c_vid = 41`) combined with `dhcp_client` IPv4 acquisition, QinQ gateway ARP,
LAN→WAN HTTP NAT forwarding, and unicast T1 lease renewal — with **no** kernel
VLAN devices (`wan0.100` / `wan0.100.41`) on the router.
