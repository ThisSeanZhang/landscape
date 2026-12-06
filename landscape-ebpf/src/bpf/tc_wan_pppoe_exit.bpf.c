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
#define PPPOE_IPV6_MAX_EXT_HDRS 6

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
const volatile u16 pppoe_mtu = PPPOE_DEFAULT_INNER_MTU;

static __always_inline int tc_pppoe_inner_l4_proto(struct __sk_buff *skb, bool is_v6, u8 *l4_proto,
                                                   u32 *l4_off) {
    char *data = skb_data(skb);
    char *data_end = skb_data_end(skb);
    barrier_var(data);

    if (!is_v6) {
        struct iphdr *iph = (struct iphdr *)(data + sizeof(struct ethhdr));
        u8 ver = 0;
        u8 ihl = 0;
        if (likely((char *)(iph + 1) <= data_end)) {
            ver = iph->version;
            ihl = iph->ihl;
            *l4_proto = iph->protocol;
        } else {
            if (skb->len < sizeof(struct ethhdr) + sizeof(struct iphdr)) return -1;
            struct iphdr iph_copy;
            if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &iph_copy, sizeof(iph_copy)) < 0)
                return -1;
            ver = iph_copy.version;
            ihl = iph_copy.ihl;
            *l4_proto = iph_copy.protocol;
        }
        if (ver != 4 || ihl < 5) return -1;
        u32 off = sizeof(struct ethhdr) + ((u32)ihl * 4U);
        if (off > skb->len) return -1;
        *l4_off = off;
        return 0;
    }

    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + sizeof(struct ethhdr));
    u8 ver = 0;
    u8 nexthdr = 0;
    if (likely((char *)(ip6h + 1) <= data_end)) {
        ver = ip6h->version;
        nexthdr = ip6h->nexthdr;
    } else {
        if (skb->len < sizeof(struct ethhdr) + sizeof(struct ipv6hdr)) return -1;
        struct ipv6hdr ip6h_copy;
        if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip6h_copy, sizeof(ip6h_copy)) < 0)
            return -1;
        ver = ip6h_copy.version;
        nexthdr = ip6h_copy.nexthdr;
    }
    if (ver != 6) return -1;

    u32 ext_off = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
    if (likely(nexthdr == IPPROTO_TCP || nexthdr == IPPROTO_UDP)) {
        *l4_proto = nexthdr;
        *l4_off = ext_off;
        return 0;
    }

    for (int i = 0; i < PPPOE_IPV6_MAX_EXT_HDRS; i++) {
        if (nexthdr == 0 || nexthdr == 43 || nexthdr == 60) {
            u8 hdr[2];
            if (bpf_skb_load_bytes(skb, ext_off, hdr, sizeof(hdr)) < 0) return -1;
            u32 ext_len = ((u32)hdr[1] + 1U) * 8U;
            if (ext_off > skb->len || ext_len > skb->len - ext_off) return -1;
            nexthdr = hdr[0];
            ext_off += ext_len;
        } else if (nexthdr == 44) {
            if (ext_off > skb->len || 8U > skb->len - ext_off) return -1;
            if (bpf_skb_load_bytes(skb, ext_off, &nexthdr, sizeof(nexthdr)) < 0) return -1;
            ext_off += 8U;
        } else {
            break;
        }
    }

    if (nexthdr == 0 || nexthdr == 43 || nexthdr == 44 || nexthdr == 60) return -1;

    *l4_proto = nexthdr;
    *l4_off = ext_off;
    return 0;
}

// Native PPPoE terminal: the dedicated exit encapsulates IPv4/IPv6 packets with
// the per-link session template before the shared neighbour finish. Valid
// non-IP Ethernet frames pass through untouched; truncation, MTU/GSO violations,
// or encap helper failures fail closed with TC_ACT_SHOT so raw unencapsulated
// IP packets never leak onto the PPPoE link.
static __always_inline int tc_pppoe_encap(struct __sk_buff *skb) {
    u8 l3_protocol = 0;
    int l3_ret = current_l3_protocol(skb, sizeof(struct ethhdr), &l3_protocol);
    if (l3_ret == TC_ACT_UNSPEC) return TC_ACT_OK;
    if (l3_ret != TC_ACT_OK) return TC_ACT_SHOT;

    bool is_v6 = l3_protocol == LANDSCAPE_IPV6_TYPE;

    u32 inner_mtu = pppoe_mtu ? (u32)pppoe_mtu : PPPOE_DEFAULT_INNER_MTU;
    if (inner_mtu > PPPOE_MAX_INNER_MTU) inner_mtu = PPPOE_MAX_INNER_MTU;
    u32 max_inner_eth_len = sizeof(struct ethhdr) + inner_mtu;

    bool is_gso = skb->gso_segs > 1 || skb->gso_size != 0;
    if (!is_gso && skb->len > max_inner_eth_len) return TC_ACT_SHOT;

    u8 l4_proto = 0;
    u32 l4_off = 0;
    if (tc_pppoe_inner_l4_proto(skb, is_v6, &l4_proto, &l4_off) < 0) return TC_ACT_SHOT;

    // Enforce per-segment MTU bounds and choose BPF_F_ADJ_ROOM_FIXED_GSO:
    // - Non-TCP GSO (SKB_GSO_UDP_L4) requires FIXED_GSO in bpf_skb_net_grow()
    //   (otherwise -ENOTSUPP), which keeps gso_size unchanged; reject any
    //   superpacket whose per-segment size exceeds the negotiated PPPoE MTU.
    // - TCP GSO that already fits within pppoe_mtu (e.g. host per-route
    //   RTAX_MTU or MSS-clamped LAN flows) also uses FIXED_GSO so gso_size is
    //   not needlessly shrunk by another 8 bytes. TCP GSO that exceeds
    //   pppoe_mtu by at most 8 bytes (unclamped 1500B LAN traffic) omits
    //   FIXED_GSO so skb_decrease_gso_size(8) trims it into bounds; anything
    //   larger fails closed.
    u64 adj_flag = is_v6 ? BPF_F_ADJ_ROOM_ENCAP_L3_IPV6 : BPF_F_ADJ_ROOM_ENCAP_L3_IPV4;
    if (is_gso) {
        if (l4_proto == IPPROTO_TCP) {
            if (l4_off > skb->len || sizeof(struct tcphdr) > skb->len - l4_off) return TC_ACT_SHOT;
            u8 doff_byte = 0;
            if (bpf_skb_load_bytes(skb, l4_off + 12, &doff_byte, 1) < 0) return TC_ACT_SHOT;
            u32 tcp_hdr_len = ((u32)(doff_byte >> 4)) * 4U;
            if (tcp_hdr_len < sizeof(struct tcphdr) || tcp_hdr_len > skb->len - l4_off)
                return TC_ACT_SHOT;
            if (l4_off > max_inner_eth_len || tcp_hdr_len > max_inner_eth_len - l4_off)
                return TC_ACT_SHOT;
            u32 max_seg_payload = max_inner_eth_len - (l4_off + tcp_hdr_len);
            if (skb->gso_size == 0) return TC_ACT_SHOT;
            if (skb->gso_size <= max_seg_payload) {
                adj_flag |= BPF_F_ADJ_ROOM_FIXED_GSO;
            } else if (skb->gso_size <= 8U || (skb->gso_size - 8U) > max_seg_payload) {
                return TC_ACT_SHOT;
            }
        } else {
            u32 l4_hdr_len = (l4_proto == IPPROTO_UDP) ? (u32)sizeof(struct udphdr) : 0U;
            if (l4_hdr_len > 0 && (l4_off > skb->len || l4_hdr_len > skb->len - l4_off))
                return TC_ACT_SHOT;
            if (l4_off > max_inner_eth_len || l4_hdr_len > max_inner_eth_len - l4_off)
                return TC_ACT_SHOT;
            u32 seg_hdr_len = l4_off + l4_hdr_len;
            if (skb->gso_size == 0 || skb->gso_size > max_inner_eth_len - seg_hdr_len)
                return TC_ACT_SHOT;
            adj_flag |= BPF_F_ADJ_ROOM_FIXED_GSO;
        }
    }

    struct pppoe_egress_tmpl hdr = pppoe_tmpl;
    hdr.length = bpf_htons((u16)(skb->len - sizeof(struct ethhdr) + 2));
    hdr.protocol = is_v6 ? ETH_P_PPP_IPV6 : ETH_P_PPP_IPV4;

    if (bpf_skb_adjust_room(skb, 8, BPF_ADJ_ROOM_MAC, adj_flag) < 0) return TC_ACT_SHOT;

    if (bpf_skb_store_bytes(skb, 0, &hdr, sizeof(hdr), 0) < 0) return TC_ACT_SHOT;

    return TC_ACT_OK;
}

SEC("tc/egress")
int tc_wan_pppoe_exit_redirect(struct __sk_buff *skb) {
    if (tc_pppoe_encap(skb) != TC_ACT_OK) return TC_ACT_SHOT;
    struct vlan_egress_cfg cfg = vlan_cfg;
    if (cfg.layers != 0 && tc_vlan_encap(skb, &cfg) != 0) {
        return TC_ACT_SHOT;
    }
    return tc_exit_neigh4(skb);
}
