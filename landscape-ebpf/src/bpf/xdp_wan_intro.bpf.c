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

SEC("xdp")
int xdp_wan_intro(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    //
    // xdp_wan_intro — WAN XDP ingress entry point
    //   Attached to WAN interfaces.  Classifies incoming packets and
    //   dispatches them into the WAN→LAN chain via xdp_pipe_root_progs.
    //   The LAN counterpart is xdp_lan_route, attached to LAN interfaces.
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
