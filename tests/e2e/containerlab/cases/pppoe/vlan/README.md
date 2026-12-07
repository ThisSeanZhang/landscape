# pppoe/vlan

Verifies native eBPF single-VLAN (`vid = 41`) encapsulation combined with
`pppoe_native` on `wan0` without creating a kernel `wan0.41` VLAN device.

## What it checks

1. `wan` creates `eth1.41` and runs `pppoe-server` on `eth1.41`.
2. `router` configures `wan0` with `kind = pppoe_native` and
   `vlan = { t = "single", vid = 41 }` — and has **no** kernel `wan0.41` netdev.
3. A LAN client exchanges UDP echo packets with `198.51.100.1` over the VLAN-41
   PPPoE session, survives a server-side `ppp0` teardown and redial, and
   `tcpdump -e` on `wan` `eth1` confirms `802.1Q vlan 41` on both discovery
   (`PADS`/`PADT`/replacement `PADS`) and session (`0x8864`) frames.
