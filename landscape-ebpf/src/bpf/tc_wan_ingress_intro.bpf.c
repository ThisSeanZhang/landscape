#include "vmlinux.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "base/pppoe_def.h"

#include "chain/tc_cb.h"
#include "chain/tc_handoff.h"
#include "map/wan_ctrl.h"
#include "map/wan_trie.h"

char LICENSE[] SEC("license") = "GPL";

const volatile u32 current_l3_offset = 14;

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1024);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} tc_pipe_root_progs SEC(".maps");

/* WAN dispatch trie shared with the XDP seed (reuse_fd before load).
 * Dispatch roots are tc_pipe_root_progs slots, indexed by the owning WAN
 * link's chain id.
 */
WAN_TRIE_DECLARE(wan_trie_arena);

static __always_inline int tc_intro_pppoe(struct __sk_buff *skb) {
    const u32 l3 = sizeof(struct ethhdr) + sizeof(struct pppoe_header);
    const u32 max_head = l3 + sizeof(struct ipv6hdr);
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + l3 > data_end) {
        /* Pull enough for either family while bringing the session header in. */
        u32 len = skb->len;
        if (len < l3) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_PPPOE_CTRL);
            }
            return TC_ACT_OK;
        }
        if (bpf_skb_pull_data(skb, len < max_head ? len : max_head)) return TC_ACT_OK;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
        if (data + l3 > data_end) return TC_ACT_OK;
    }

    const struct pppoe_header *ppp = data + sizeof(struct ethhdr);
    __be16 protocol = ppp->protocol;
    if (protocol != ETH_P_PPP_IPV4 && protocol != ETH_P_PPP_IPV6) {
        if (!xdp_handoff_enabled) {
            wan_ctrl_emit_tc(skb, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_PPPOE_CTRL);
        }
        return TC_ACT_OK;
    }

    u64 key = wan_trie_key_ppp(skb->ifindex, ppp->session_id);
    u32 root = wan_trie_resolve(wan_trie_table(&wan_trie_arena), key);
    if (!root) return TC_ACT_OK;

    /* Only the local-stack exception depends on the inner destination. */
    bool is_v4 = protocol == ETH_P_PPP_IPV4;
    u32 need = is_v4 ? l3 + sizeof(struct iphdr) : max_head;
    if (data + need > data_end) {
        if (need > skb->len || bpf_skb_pull_data(skb, need)) return TC_ACT_OK;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
    }
    bool to_stack;
    __be16 proto;
    if (is_v4) {
        const struct iphdr *ip = data + l3;
        if ((void *)(ip + 1) > data_end) return TC_ACT_OK;
        to_stack = is_broadcast_ip4(ip->daddr);
        proto = ETH_IPV4;
    } else {
        const struct ipv6hdr *ip6 = data + l3;
        if ((void *)(ip6 + 1) > data_end) return TC_ACT_OK;
        to_stack = is_broadcast_ip6(ip6->daddr.in6_u.u6_addr8);
        proto = ETH_IPV6;
    }

    /* A single VLAN tag can live entirely in metadata. Nest and remove two
     * tags so the kernel rereads the rewritten EtherType into skb->protocol. */
    if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &proto, sizeof(proto), 0))
        return TC_ACT_SHOT;
    if (bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), 0)) return TC_ACT_SHOT;
    if (bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), 0)) return TC_ACT_SHOT;
    if (bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
    if (bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
    if (bpf_skb_adjust_room(skb, -(int)sizeof(*ppp), BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_FIXED_GSO))
        return TC_ACT_SHOT;

    if (to_stack) return TC_ACT_OK;
    bpf_tail_call(skb, &tc_pipe_root_progs, root);
    return TC_ACT_SHOT;
}

static __always_inline void tc_intro_dispatch(struct __sk_buff *skb, u64 key) {
    u32 root = wan_trie_resolve(wan_trie_table(&wan_trie_arena), key);
    if (root) {
        bpf_tail_call(skb, &tc_pipe_root_progs, root);
    }
}

static __always_inline int tc_pop_vlans(struct __sk_buff *skb, u8 vlan_layers) {
    if (bpf_skb_vlan_pop(skb)) return -1;
    if (vlan_layers == 2 && bpf_skb_vlan_pop(skb)) return -1;
    return 0;
}

static __noinline int tc_intro_vlan(struct __sk_buff *skb) {
    u16 vid1 = skb->vlan_tci & 0x0fff;
    u8 vlan_layers = 1;
    u16 vid2 = 0;
    __be16 proto = skb->protocol;
    u32 l3_off = sizeof(struct ethhdr);

    if (proto == bpf_htons(0x8100)) {
        u32 need = sizeof(struct ethhdr) + sizeof(struct vlan_hdr);
        void *data = (void *)(long)skb->data;
        void *data_end = (void *)(long)skb->data_end;
        if (data + need > data_end) {
            if (skb->len < need || bpf_skb_pull_data(skb, need)) return TC_ACT_OK;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            if (data + need > data_end) return TC_ACT_OK;
        }
        struct vlan_hdr *vh2 = data + sizeof(struct ethhdr);
        vid2 = bpf_ntohs(vh2->h_vlan_TCI) & 0x0fff;
        proto = vh2->h_vlan_encapsulated_proto;
        vlan_layers = 2;
        l3_off = need;
    }

    struct wan_trie_tbl __arena *tbl = wan_trie_table(&wan_trie_arena);

    if (proto == ETH_IPV4) {
        u32 need = l3_off + sizeof(struct iphdr);
        void *data = (void *)(long)skb->data;
        void *data_end = (void *)(long)skb->data_end;
        if (data + need > data_end) {
            if (skb->len < need || bpf_skb_pull_data(skb, need)) return TC_ACT_OK;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            if (data + need > data_end) return TC_ACT_OK;
        }
        struct iphdr *iph = data + l3_off;
        if (unlikely(is_broadcast_ip4(iph->daddr))) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, vlan_layers, vid1, vid2, (u16)l3_off,
                                 WAN_CTRL_KIND_IPV4_CTRL);
            }
            return TC_ACT_OK;
        }
        u64 k1 = wan_trie_key_v4(iph->daddr);
        u32 root =
            vlan_layers == 1
                ? wan_trie_resolve_vlan1(tbl, wan_trie_key_vlan1_5b(skb->ifindex, vid1), k1)
                : wan_trie_resolve_vlan2(tbl, wan_trie_key_vlan2_7b(skb->ifindex, vid1, vid2), k1);
        if (!root) return TC_ACT_SHOT;
        if (tc_pop_vlans(skb, vlan_layers)) return TC_ACT_SHOT;
        bpf_tail_call(skb, &tc_pipe_root_progs, root);
        return TC_ACT_SHOT;
    }

    if (proto == ETH_IPV6) {
        u32 need = l3_off + sizeof(struct ipv6hdr);
        void *data = (void *)(long)skb->data;
        void *data_end = (void *)(long)skb->data_end;
        if (data + need > data_end) {
            if (skb->len < need || bpf_skb_pull_data(skb, need)) return TC_ACT_OK;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            if (data + need > data_end) return TC_ACT_OK;
        }
        struct ipv6hdr *ip6h = data + l3_off;
        if (unlikely(is_broadcast_ip6(ip6h->daddr.in6_u.u6_addr8))) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, vlan_layers, vid1, vid2, (u16)l3_off,
                                 WAN_CTRL_KIND_IPV6_CTRL);
            }
            return TC_ACT_OK;
        }
        u64 prefix64 = 0;
        __builtin_memcpy(&prefix64, &ip6h->daddr, sizeof(prefix64));
        u32 root =
            vlan_layers == 1
                ? wan_trie_resolve_vlan1(tbl, wan_trie_key_vlan1_5b(skb->ifindex, vid1), prefix64)
                : wan_trie_resolve_vlan2(tbl, wan_trie_key_vlan2_7b(skb->ifindex, vid1, vid2),
                                         prefix64);
        if (!root) return TC_ACT_SHOT;
        if (tc_pop_vlans(skb, vlan_layers)) return TC_ACT_SHOT;
        bpf_tail_call(skb, &tc_pipe_root_progs, root);
        return TC_ACT_SHOT;
    }

    if (unlikely(proto != ETH_P_PPP_SES)) {
        if (!xdp_handoff_enabled) {
            if (proto == ETH_P_PPP_DISC) {
                wan_ctrl_emit_tc(skb, vlan_layers, vid1, vid2, (u16)l3_off,
                                 WAN_CTRL_KIND_PPPOE_DISC);
            } else if (proto == bpf_htons(0x0806)) {
                wan_ctrl_emit_tc(skb, vlan_layers, vid1, vid2, (u16)l3_off, WAN_CTRL_KIND_ARP);
            }
        }
        return TC_ACT_OK;
    }

    u32 ppp_end = l3_off + sizeof(struct pppoe_header);
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + ppp_end > data_end) {
        if (skb->len < ppp_end) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, vlan_layers, vid1, vid2, (u16)l3_off,
                                 WAN_CTRL_KIND_PPPOE_CTRL);
            }
            return TC_ACT_OK;
        }
        if (bpf_skb_pull_data(skb, ppp_end)) return TC_ACT_OK;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
        if (data + ppp_end > data_end) return TC_ACT_OK;
    }

    const struct pppoe_header *ppp = data + l3_off;
    __be16 ppp_proto = ppp->protocol;
    if (ppp_proto != ETH_P_PPP_IPV4 && ppp_proto != ETH_P_PPP_IPV6) {
        if (!xdp_handoff_enabled) {
            wan_ctrl_emit_tc(skb, vlan_layers, vid1, vid2, (u16)l3_off, WAN_CTRL_KIND_PPPOE_CTRL);
        }
        return TC_ACT_OK;
    }

    u32 root =
        vlan_layers == 1
            ? wan_trie_resolve(tbl, wan_trie_key_vlan1_ppp(skb->ifindex, vid1, ppp->session_id))
            : wan_trie_resolve_vlan2(tbl, wan_trie_key_vlan2_7b(skb->ifindex, vid1, vid2),
                                     wan_trie_key_vlan_ppp(ppp->session_id));
    if (!root) return TC_ACT_OK;

    bool is_v4 = ppp_proto == ETH_P_PPP_IPV4;
    u32 need = ppp_end + (is_v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr));
    if (data + need > data_end) {
        if (need > skb->len || bpf_skb_pull_data(skb, need)) return TC_ACT_OK;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
    }

    bool to_stack;
    __be16 l2_proto;
    if (is_v4) {
        const struct iphdr *ip = data + ppp_end;
        if ((void *)(ip + 1) > data_end) return TC_ACT_OK;
        to_stack = is_broadcast_ip4(ip->daddr);
        l2_proto = ETH_IPV4;
    } else {
        const struct ipv6hdr *ip6 = data + ppp_end;
        if ((void *)(ip6 + 1) > data_end) return TC_ACT_OK;
        to_stack = is_broadcast_ip6(ip6->daddr.in6_u.u6_addr8);
        l2_proto = ETH_IPV6;
    }

    if (tc_pop_vlans(skb, vlan_layers)) return TC_ACT_SHOT;
    if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &l2_proto, sizeof(l2_proto), 0))
        return TC_ACT_SHOT;
    if (bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), 0)) return TC_ACT_SHOT;
    if (bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), 0)) return TC_ACT_SHOT;
    if (bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
    if (bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
    if (bpf_skb_adjust_room(skb, -(int)sizeof(struct pppoe_header), BPF_ADJ_ROOM_MAC,
                            BPF_F_ADJ_ROOM_FIXED_GSO))
        return TC_ACT_SHOT;

    if (to_stack) return TC_ACT_OK;
    bpf_tail_call(skb, &tc_pipe_root_progs, root);
    return TC_ACT_SHOT;
}

SEC("tc/ingress")
int tc_wan_ingress_intro(struct __sk_buff *skb) {
    int handoff_ret = xdp_handoff_check(skb, false);
    if (handoff_ret != TC_ACT_OK) return handoff_ret;

    if (current_l3_offset == sizeof(struct ethhdr)) {
        if (unlikely(skb->vlan_present)) return tc_intro_vlan(skb);
        if (skb->protocol == ETH_P_PPP_SES) return tc_intro_pppoe(skb);
        if (unlikely(skb->protocol == ETH_P_PPP_DISC)) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_PPPOE_DISC);
            }
            return TC_ACT_OK;
        }
        if (unlikely(skb->protocol == bpf_htons(0x0806))) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_ARP);
            }
            return TC_ACT_OK;
        }
    }

    u64 key64 = 0;
    bool is_ipv4;
    int ret;

    ret = current_pkg_type(skb, current_l3_offset, &is_ipv4);
    if (ret != TC_ACT_OK) return TC_ACT_OK;

    char *data = (char *)(long)skb->data;
    char *data_end = (char *)(long)skb->data_end;

    if (is_ipv4) {
        if ((u64)current_l3_offset + sizeof(struct iphdr) > MAX_OFFSET) return TC_ACT_OK;
        struct iphdr *iph = (struct iphdr *)(data + current_l3_offset);
        if ((char *)(iph + 1) > data_end) {
            __u32 need = current_l3_offset + sizeof(*iph);
            if (bpf_skb_pull_data(skb, need) != 0) return TC_ACT_OK;
            data = (char *)(long)skb->data;
            data_end = (char *)(long)skb->data_end;
            iph = (struct iphdr *)(data + current_l3_offset);
            if ((char *)(iph + 1) > data_end) return TC_ACT_OK;
        }

        if (unlikely(is_broadcast_ip4(iph->daddr))) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, 0, 0, 0, current_l3_offset, WAN_CTRL_KIND_IPV4_CTRL);
            }
            return TC_ACT_OK;
        }

        key64 = wan_trie_key_v4(iph->daddr);
    } else {
        if ((u64)current_l3_offset + sizeof(struct ipv6hdr) > MAX_OFFSET) return TC_ACT_OK;
        struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + current_l3_offset);
        if ((char *)(ip6h + 1) > data_end) {
            __u32 need = current_l3_offset + sizeof(*ip6h);
            if (bpf_skb_pull_data(skb, need) != 0) return TC_ACT_OK;
            data = (char *)(long)skb->data;
            data_end = (char *)(long)skb->data_end;
            ip6h = (struct ipv6hdr *)(data + current_l3_offset);
            if ((char *)(ip6h + 1) > data_end) return TC_ACT_OK;
        }

        if (unlikely(is_broadcast_ip6(ip6h->daddr.in6_u.u6_addr8))) {
            if (!xdp_handoff_enabled) {
                wan_ctrl_emit_tc(skb, 0, 0, 0, current_l3_offset, WAN_CTRL_KIND_IPV6_CTRL);
            }
            return TC_ACT_OK;
        }

        __builtin_memcpy(&key64, &ip6h->daddr, sizeof(key64));
    }

    // The trie is the only dispatch authority: WAN links publish their
    // v4/v6 (and PPP) keys before this program can see their traffic.
    tc_intro_dispatch(skb, key64);

    return TC_ACT_SHOT;
}
