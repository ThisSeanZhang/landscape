#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "base/pppoe_def.h"

#include "chain/tc_exit_redirect.h"
#include "chain/vlan_encap.h"

char LICENSE[] SEC("license") = "GPL";

#define PPPOE_DEFAULT_INNER_MTU 1492U
#define PPPOE_MAX_INNER_MTU 65533U

struct pppoe_egress_tmpl {
    unsigned char dmac[6];
    unsigned char smac[6];
    __be16 eth_proto;
    __u8 ver_type;
    __u8 code;
    __be16 session_id;
    __be16 length;
    __be16 protocol;
} __attribute__((packed));

const volatile struct pppoe_egress_tmpl pppoe_tmpl = {};
const volatile struct vlan_egress_cfg vlan_cfg = {};
// This link's chain id. Stamped into skb->mark on egress so the HTB
// dispatcher's fw filter routes the packet into this link's class.
const volatile u32 current_chain = 0;
const volatile u16 pppoe_mtu = PPPOE_DEFAULT_INNER_MTU;

// Minimal L3 sanity check for non-GSO IPv4/IPv6 packets. Intentionally avoids
// L4 parsing and IPv6 extension-header/fragment walking on the TC egress hot
// path so valid fragmented or extension-headed IPv6 packets encapsulate
// cleanly without maintaining a second parser alongside `bpf/base/ipv6.h`.
static __always_inline int tc_pppoe_check_l3_hdr(struct __sk_buff *skb, bool is_v6) {
    u32 min_l3_len = is_v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
    if (unlikely(skb->len < sizeof(struct ethhdr) + min_l3_len)) return -1;

    u8 ver_ihl = 0;
    char *data = skb_data(skb);
    char *data_end = skb_data_end(skb);
    barrier_var(data);
    if (likely(data + sizeof(struct ethhdr) + 1 <= data_end)) {
        ver_ihl = *(u8 *)(data + sizeof(struct ethhdr));
    } else if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ver_ihl, 1) < 0) {
        return -1;
    }

    if (!is_v6) {
        u8 ver = ver_ihl >> 4;
        u8 ihl = ver_ihl & 0x0f;
        if (unlikely(ver != 4 || ihl < 5)) return -1;
        u32 ip_hdr_end = sizeof(struct ethhdr) + ((u32)ihl * 4U);
        if (unlikely(ip_hdr_end > skb->len)) return -1;
    } else {
        if (unlikely((ver_ihl >> 4) != 6)) return -1;
    }

    return 0;
}

// Native PPPoE TC egress terminal: encapsulates non-GSO IPv4/IPv6 packets with
// the per-link session template before optional VLAN push and neighbour finish.
//
// Scope & responsibility boundaries:
// - Host-originated PMTU / IPv4 fragmentation is enforced before TC egress by
//   per-route RTAX_MTU. TCP MSS clamping (`mss.rs`) is optional and disabled by
//   default, and `disable_gro()` is best-effort (logs and ignores failures).
//   Direct LAN->WAN `bpf_redirect` (`tc_lan_route.bpf.c`) bypasses
//   kernel IP forwarding and does not currently emit ICMP Fragmentation Needed
//   or ICMPv6 Packet Too Big feedback; oversize redirected packets are dropped
//   silently here until PMTU feedback is implemented at the routing/forwarding
//   layer. This terminal acts strictly as a fail-closed MTU/framing guardrail
//   (`TC_ACT_SHOT` before VLAN encap) so raw or oversize IP frames never leak
//   onto the PPPoE link.
// - Kernel PPPoE GSO support varies by kernel version and module state: older
//   kernels (such as 6.12/6.18 LTS) do not implement `pppoe_gso_segment()`,
//   whereas Linux 7.2+ implements `pppoe_gso_segment()` in the loadable `pppoe`
//   kernel module (`drivers/net/ppp/pppoe.c`) for `ETH_P_PPP_SES` (0x8864).
//   Native eBPF PPPoE does not load `pppoe.ko`, and even with `pppoe.ko`
//   loaded, TC egress leaves `skb->protocol` at ETH_P_IP/ETH_P_IPV6 while
//   `bpf_skb_adjust_room(BPF_ADJ_ROOM_MAC)` shifts `network_header` onto the
//   8-byte PPPoE header. Consequently `validate_xmit_skb()` dispatches to
//   `inet_gso_segment()` / `ipv6_gso_segment()` (not `pppoe_gso_segment()`),
//   failing with `-EINVAL` / `-EPROTONOSUPPORT` (or, with
//   `bpf_skb_change_head()`, cloning stale superpacket PPPoE Length across
//   segments). Reject unsegmented GSO superpackets (`gso_size != 0 ||
//   gso_segs > 1`) fail-closed here (meaning unsegmented GSO traffic on
//   TX-GSO-enabled interfaces is dropped); single-segment frames
//   (`gso_size == 0 && gso_segs <= 1`) encapsulate with exact per-frame PPPoE
//   Length.
// - The separate XDP PPPoE stage (`bpf/xdp_pppoe.bpf.c`) is out of scope here.
static __always_inline int tc_pppoe_encap(struct __sk_buff *skb) {
    u8 l3_protocol = 0;
    int l3_ret = current_l3_protocol(skb, sizeof(struct ethhdr), &l3_protocol);
    if (l3_ret == TC_ACT_UNSPEC) return TC_ACT_OK;
    if (l3_ret != TC_ACT_OK) return TC_ACT_SHOT;

    if (unlikely(skb->gso_size != 0 || skb->gso_segs > 1)) return TC_ACT_SHOT;

    bool is_v6 = l3_protocol == LANDSCAPE_IPV6_TYPE;

    u32 inner_mtu = pppoe_mtu ? (u32)pppoe_mtu : PPPOE_DEFAULT_INNER_MTU;
    if (inner_mtu > PPPOE_MAX_INNER_MTU) inner_mtu = PPPOE_MAX_INNER_MTU;
    if (unlikely(skb->len > sizeof(struct ethhdr) + inner_mtu)) return TC_ACT_SHOT;

    if (unlikely(tc_pppoe_check_l3_hdr(skb, is_v6) < 0)) return TC_ACT_SHOT;

    struct pppoe_egress_tmpl hdr = pppoe_tmpl;
    hdr.length = bpf_htons((u16)(skb->len - sizeof(struct ethhdr) + 2));
    hdr.protocol = is_v6 ? ETH_P_PPP_IPV6 : ETH_P_PPP_IPV4;

    if (bpf_skb_adjust_room(skb, 8, BPF_ADJ_ROOM_MAC, 0) < 0) return TC_ACT_SHOT;

    if (bpf_skb_store_bytes(skb, 0, &hdr, sizeof(hdr), 0) < 0) return TC_ACT_SHOT;

    return TC_ACT_OK;
}

SEC("tc/egress")
int tc_wan_pppoe_exit_redirect(struct __sk_buff *skb) {
    if (tc_pppoe_encap(skb) != TC_ACT_OK) return TC_ACT_SHOT;
    // Fold the CAKE tin minor (already in skb->priority low bits) into the
    // leaf cake handle (0x100 + chain id) before stamping the chain id.
    // Unclassified defaults to Best Effort so cake never falls back to DSCP,
    // which is unreliable under native PPPoE encapsulation.
    u32 qos = skb->priority & 0xFu;
    if (qos < 1 || qos > 4) qos = 2;
    skb->priority = ((0x100u + current_chain) << 16) | qos;
    skb->mark = current_chain;
    struct vlan_egress_cfg cfg = vlan_cfg;
    if (cfg.layers != 0 && tc_vlan_encap(skb, &cfg) != 0) {
        return TC_ACT_SHOT;
    }
    return tc_exit_neigh4(skb);
}
