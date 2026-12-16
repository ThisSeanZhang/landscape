#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"
#include "base/pppoe_def.h"

#include "chain/xdp_meta.h"
#include "chain/xdp_wan_maps.h"
#include "chain/xdp_from_wan_exit_maps.h"
#include "chain/xdp_lan_maps.h"
#include "map/wan_ctrl.h"
#include "map/wan_trie.h"

char LICENSE[] SEC("license") = "GPL";

/* WAN dispatch trie in the seed arena. This program owns the userspace
 * mmap; the per-if TC intros reuse its fd at load time and read the same
 * table. Dispatch roots are prog-array slots, indexed by the owning WAN
 * link's chain id.
 */
WAN_TRIE_DECLARE(wan_trie_arena);

static __always_inline void wan_intro_tailcall_root(struct xdp_md *ctx, u32 root_index) {
    bpf_tail_call(ctx, &xdp_pipe_root_progs, root_index);
    ld_from_wan_log("wan_intro tail call failed, root_index=%u", root_index);
}

/* Primary key hit -> its chain root; miss -> XDP_DROP (default-deny).
 * The trie is the only dispatch authority: every WAN link publishes its
 * v4/v6/PPP keys (with its chain id as value) before this program can
 * see its traffic. */
static __always_inline int wan_intro_dispatch(struct xdp_md *ctx, u64 key) {
    u32 root = wan_trie_resolve(wan_trie_table(&wan_trie_arena), key);
    if (root) {
        wan_intro_tailcall_root(ctx, root);
    }
    return XDP_DROP;
}

static __always_inline int wan_xdp_strip_and_dispatch(struct xdp_md *ctx, u32 strip_len,
                                                      __be16 new_proto, bool is_bcast, u32 root) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_DROP;
    }

    u8 mac_pair[12];
    __builtin_memcpy(mac_pair, eth->h_dest, sizeof(mac_pair));

    int result = bpf_xdp_adjust_head(ctx, (int)strip_len);
    if (result != 0) {
        ld_from_wan_log("bpf_xdp_adjust_head(%u) failed: %d", strip_len, result);
        return XDP_DROP;
    }

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = (struct ethhdr *)data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_DROP;
    }

    __builtin_memcpy(eth->h_dest, mac_pair, sizeof(mac_pair));
    eth->h_proto = new_proto;

    if (is_bcast) {
        return XDP_PASS;
    }

    wan_intro_tailcall_root(ctx, root);
    return XDP_PASS;
}

static __noinline int wan_intro_vlan_xdp(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    struct vlan_hdr *vh1 = (struct vlan_hdr *)(eth + 1);
    if ((void *)(vh1 + 1) > data_end) {
        return XDP_PASS;
    }

    u16 vid1 = bpf_ntohs(vh1->h_vlan_TCI) & 0x0fff;
    __be16 proto = vh1->h_vlan_encapsulated_proto;
    void *l3 = (void *)(vh1 + 1);
    u8 vlan_layers = 1;
    u16 vid2 = 0;
    u32 strip_len = sizeof(struct vlan_hdr);

    if (proto == bpf_htons(0x8100)) {
        struct vlan_hdr *vh2 = l3;
        if ((void *)(vh2 + 1) > data_end) {
            return XDP_PASS;
        }
        vid2 = bpf_ntohs(vh2->h_vlan_TCI) & 0x0fff;
        proto = vh2->h_vlan_encapsulated_proto;
        l3 = (void *)(vh2 + 1);
        vlan_layers = 2;
        strip_len = 2 * sizeof(struct vlan_hdr);
    }

    u16 l3_offset = (u16)(sizeof(struct ethhdr) + strip_len);
    struct wan_trie_tbl __arena *tbl = wan_trie_table(&wan_trie_arena);

    if (proto == ETH_IPV4) {
        struct iphdr *iph = l3;
        if ((void *)(iph + 1) > data_end) {
            return XDP_PASS;
        }
        if (unlikely(is_broadcast_ip4(iph->daddr))) {
            wan_ctrl_emit_xdp(ctx, vlan_layers, vid1, vid2, l3_offset, WAN_CTRL_KIND_IPV4_CTRL);
            return XDP_PASS;
        }
        u64 k1 = wan_trie_key_v4(iph->daddr);
        u32 root =
            vlan_layers == 1
                ? wan_trie_resolve_vlan1(tbl, wan_trie_key_vlan1_5b(ctx->ingress_ifindex, vid1), k1)
                : wan_trie_resolve_vlan2(
                      tbl, wan_trie_key_vlan2_7b(ctx->ingress_ifindex, vid1, vid2), k1);
        if (!root) {
            return XDP_DROP;
        }
        return wan_xdp_strip_and_dispatch(ctx, strip_len, ETH_IPV4, false, root);
    }

    if (proto == ETH_IPV6) {
        struct ipv6hdr *ip6h = l3;
        if ((void *)(ip6h + 1) > data_end) {
            return XDP_PASS;
        }
        if (unlikely(is_broadcast_ip6(ip6h->daddr.in6_u.u6_addr8))) {
            wan_ctrl_emit_xdp(ctx, vlan_layers, vid1, vid2, l3_offset, WAN_CTRL_KIND_IPV6_CTRL);
            return XDP_PASS;
        }
        u64 prefix64 = 0;
        __builtin_memcpy(&prefix64, &ip6h->daddr, sizeof(prefix64));
        u32 root =
            vlan_layers == 1
                ? wan_trie_resolve_vlan1(tbl, wan_trie_key_vlan1_5b(ctx->ingress_ifindex, vid1),
                                         prefix64)
                : wan_trie_resolve_vlan2(
                      tbl, wan_trie_key_vlan2_7b(ctx->ingress_ifindex, vid1, vid2), prefix64);
        if (!root) {
            return XDP_DROP;
        }
        return wan_xdp_strip_and_dispatch(ctx, strip_len, ETH_IPV6, false, root);
    }

    if (unlikely(proto != ETH_P_PPP_SES)) {
        if (proto == ETH_P_PPP_DISC) {
            wan_ctrl_emit_xdp(ctx, vlan_layers, vid1, vid2, l3_offset, WAN_CTRL_KIND_PPPOE_DISC);
        } else if (proto == bpf_htons(0x0806)) {
            wan_ctrl_emit_xdp(ctx, vlan_layers, vid1, vid2, l3_offset, WAN_CTRL_KIND_ARP);
        }
        return XDP_PASS;
    }

    struct pppoe_header *pppoe = l3;
    if (unlikely((void *)(pppoe + 1) > data_end)) {
        wan_ctrl_emit_xdp(ctx, vlan_layers, vid1, vid2, l3_offset, WAN_CTRL_KIND_PPPOE_CTRL);
        return XDP_PASS;
    }

    if (unlikely(pppoe->protocol != ETH_P_PPP_IPV4 && pppoe->protocol != ETH_P_PPP_IPV6)) {
        wan_ctrl_emit_xdp(ctx, vlan_layers, vid1, vid2, l3_offset, WAN_CTRL_KIND_PPPOE_CTRL);
        return XDP_PASS;
    }

    bool is_v6 = pppoe->protocol == ETH_P_PPP_IPV6;
    __be16 l2_proto = is_v6 ? ETH_IPV6 : ETH_IPV4;

    u32 root =
        vlan_layers == 1
            ? wan_trie_resolve(
                  tbl, wan_trie_key_vlan1_ppp(ctx->ingress_ifindex, vid1, pppoe->session_id))
            : wan_trie_resolve_vlan2(tbl, wan_trie_key_vlan2_7b(ctx->ingress_ifindex, vid1, vid2),
                                     wan_trie_key_vlan_ppp(pppoe->session_id));
    if (!root) {
        return XDP_PASS;
    }

    bool is_bcast;
    if (is_v6) {
        struct ipv6hdr *ip6h = (struct ipv6hdr *)(pppoe + 1);
        if ((void *)(ip6h + 1) > data_end) {
            return XDP_PASS;
        }
        is_bcast = is_broadcast_ip6(ip6h->daddr.in6_u.u6_addr8);
    } else {
        struct iphdr *iph = (struct iphdr *)(pppoe + 1);
        if ((void *)(iph + 1) > data_end) {
            return XDP_PASS;
        }
        is_bcast = is_broadcast_ip4(iph->daddr);
    }

    return wan_xdp_strip_and_dispatch(ctx, strip_len + sizeof(struct pppoe_header), l2_proto,
                                      is_bcast, root);
}

SEC("xdp")
int xdp_wan_intro(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    if (unlikely(eth->h_proto == bpf_htons(0x8100) || eth->h_proto == bpf_htons(0x88a8))) {
        return wan_intro_vlan_xdp(ctx);
    }

    //
    // xdp_wan_intro — WAN XDP ingress entry point
    //   Attached to WAN interfaces.  Classifies incoming packets and
    //   dispatches them into the WAN→LAN chain via xdp_pipe_root_progs.
    //   The LAN counterpart is xdp_lan_member, attached to LAN member interfaces.
    //
    //   │
    //   ├─ classifies IPv4 / IPv6 / PPPoE
    //   ├─ PPPoE → session trie keyed by (ingress ifindex, session id):
    //   │     own session → strips the session header, rewrites ethhdr;
    //   │                   inner bcast/multicast → stripped XDP_PASS
    //   │     miss (pppd-owned / foreign / pre-publish) → untouched PASS
    //   ├─ resolves the WAN dispatch trie (one arena trie, namespaced keys:
    //   │     IPv6 prefix64 / IPv4 daddr / PPPoE (ifindex, session); values
    //   │     are chain ids published by the WAN link hub)
    //   │     ├─ miss  → XDP_DROP (default-deny)
    //   │     └─ hit   → bpf_tail_call(&xdp_pipe_root_progs, chain)
    //   │                    │
    //   │                    ▼  chain root (linked-list head)
    //   │                         │→ &next_stage[0] → ... → wan_route
    //   │                                                    │
    //   │                                              bpf_redirect()
    //   └─ does not write meta (dispatch only classifies / dispatches)
    //

    if (eth->h_proto == ETH_IPV4) {
        struct iphdr *iph = (struct iphdr *)(eth + 1);
        if ((void *)(iph + 1) > data_end) {
            return XDP_PASS;
        }

        if (unlikely(is_broadcast_ip4(iph->daddr))) {
            wan_ctrl_emit_xdp(ctx, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_IPV4_CTRL);
            return XDP_PASS;
        }

        return wan_intro_dispatch(ctx, wan_trie_key_v4(iph->daddr));
    }

    if (eth->h_proto == ETH_IPV6) {
        struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
        if ((void *)(ip6h + 1) > data_end) {
            return XDP_PASS;
        }

        if (unlikely(is_broadcast_ip6(ip6h->daddr.in6_u.u6_addr8))) {
            wan_ctrl_emit_xdp(ctx, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_IPV6_CTRL);
            return XDP_PASS;
        }

        u64 prefix64 = 0;
        __builtin_memcpy(&prefix64, &ip6h->daddr, sizeof(prefix64));
        return wan_intro_dispatch(ctx, prefix64);
    }

    if (unlikely(eth->h_proto != ETH_P_PPP_SES)) {
        if (eth->h_proto == ETH_P_PPP_DISC) {
            wan_ctrl_emit_xdp(ctx, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_PPPOE_DISC);
        } else if (eth->h_proto == bpf_htons(0x0806)) {
            wan_ctrl_emit_xdp(ctx, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_ARP);
        }
        return XDP_PASS;
    }

    struct pppoe_header *pppoe = (struct pppoe_header *)(eth + 1);
    if (unlikely((void *)(pppoe + 1) > data_end)) {
        wan_ctrl_emit_xdp(ctx, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_PPPOE_CTRL);
        return XDP_PASS;
    }

    if (unlikely(pppoe->protocol != ETH_P_PPP_IPV4 && pppoe->protocol != ETH_P_PPP_IPV6)) {
        wan_ctrl_emit_xdp(ctx, 0, 0, 0, sizeof(struct ethhdr), WAN_CTRL_KIND_PPPOE_CTRL);
        return XDP_PASS;
    }

    bool is_v6 = pppoe->protocol == ETH_P_PPP_IPV6;
    u16 l2_proto = is_v6 ? ETH_IPV6 : ETH_IPV4;

    /* The session identifies the PPP link, and session ids are assigned
     * per-NIC by the BRAS, so the key is (ingress ifindex, session).  A
     * hit is one of OUR (native) sessions on THIS link and resolves the
     * chain root directly.  A miss is not ours — a pppd-owned session
     * (the kernel terminates that PPPoE itself and needs the original
     * frame), another operator's session, or the PADS→publish window —
     * and is passed untouched; frames we do not own are never decapped
     * and their inner IP is never consulted. */
    u32 root = wan_trie_resolve(wan_trie_table(&wan_trie_arena),
                                wan_trie_key_ppp(ctx->ingress_ifindex, pppoe->session_id));
    if (!root) {
        return XDP_PASS;
    }

    /* Our session: the inner IP is parsed only to keep broadcast and
     * multicast traffic out of the chain; those are passed up (headers
     * already stripped) for the stack to handle. */
    bool is_bcast;
    if (is_v6) {
        struct ipv6hdr *ip6h = (struct ipv6hdr *)(pppoe + 1);
        if ((void *)(ip6h + 1) > data_end) {
            return XDP_PASS;
        }

        is_bcast = is_broadcast_ip6(ip6h->daddr.in6_u.u6_addr8);
    } else {
        struct iphdr *iph = (struct iphdr *)(pppoe + 1);
        if ((void *)(iph + 1) > data_end) {
            return XDP_PASS;
        }

        is_bcast = is_broadcast_ip4(iph->daddr);
    }

    u8 mac_pair[12];
    __builtin_memcpy(mac_pair, eth->h_dest, sizeof(mac_pair));

    int result = bpf_xdp_adjust_head(ctx, 8);
    if (result != 0) {
        ld_from_wan_log("bpf_xdp_adjust_head failed: %d", result);
        return XDP_DROP;
    }

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = (struct ethhdr *)(data);
    if ((void *)(eth + 1) > data_end) {
        return XDP_DROP;
    }

    __builtin_memcpy(eth->h_dest, mac_pair, sizeof(mac_pair));
    eth->h_proto = l2_proto;

    /* Broadcast/multicast inner traffic of our own session: hand the
     * stripped (plain eth/IP) frame to the stack instead of the chain. */
    if (is_bcast) {
        return XDP_PASS;
    }

    wan_intro_tailcall_root(ctx, root);
    return XDP_PASS;
}
