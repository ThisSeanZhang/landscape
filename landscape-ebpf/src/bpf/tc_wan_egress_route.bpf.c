#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"
#include "route/tc_route_l4.h"
#include "route/route4_path.h"
#include "route/route6_path.h"
#include "route/route4_context.h"
#include "route/route6_context.h"

#include "chain/tc_cb.h"

char LICENSE[] SEC("license") = "GPL";

// ── WAN egress route ──
//
// Attached to TC egress.  `tc_wan_egress_route` decides the destination
// (local outbound routing / forwarded handoff) and tail-calls the v4/v6 route
// worker (tc_route4/6_wan_egress) through the static `ls_wan_e_tails` prog
// array; the workers tail-call into the per-link egress chain roots
// (tc_wan_egress_roots, keyed by the WAN link's chain id).  This is the
// "route" role for egress: routing happens before the chain.

const volatile u32 current_l3_offset = 14;

#define TC_EGRESS_V4_SLOT 0
#define TC_EGRESS_V6_SLOT 1
#define TC_EGRESS_DIRECT_V4_SLOT 2
#define TC_EGRESS_DIRECT_V6_SLOT 3

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1024);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} tc_wan_egress_roots SEC(".maps");

// ── tc_pick_wan & WAN-egress route cache helpers ──

#define WAN_SEARCH_MISS 0
#define WAN_SEARCH_DROP 1
#define WAN_SEARCH_DISPATCH 2
#define WAN_COLD_DISPATCH (-1000)

struct wan_egress_dispatch {
    u32 ifindex;
    u16 link_chain_id;
    u16 vlan_id;
    u8 has_mac;
    u8 is_docker;
    u8 allow_docker_vlan;
    u8 _pad;
};

static __always_inline int
tc_route4_dispatch_wan_egress_target(struct __sk_buff *skb,
                                     const struct wan_egress_dispatch *disp) {
    if (disp->ifindex != skb->ifindex) {
        if (current_l3_offset == 0 && disp->has_mac) {
            if (prepend_dummy_mac(skb, disp->is_docker) != 0) {
                ld_from_wan_log("add dummy_mac fail");
                return TC_ACT_SHOT;
            }
        }

        if (disp->allow_docker_vlan && disp->is_docker) {
            int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, disp->vlan_id);
            if (ret) ld_from_wan_log("bpf_skb_vlan_push error");
            return bpf_redirect(disp->ifindex, 0);
        }

        // The target link's egress root owns the Ethernet rewrite and the
        // neighbour fallback. Mark the cross-link handoff and let the
        // target egress hook enter that root.
        tc_cb_mark_forwarded(skb, disp->link_chain_id);
        skb->cb[0] |= TC_CB_REROUTED;
        return bpf_redirect(disp->ifindex, 0);
    }

    bpf_tail_call(skb, &tc_wan_egress_roots, disp->link_chain_id);
    return TC_ACT_SHOT;
}

static __noinline int tc_route4_wan_egress_search_sub(struct __sk_buff *skb,
                                                      const struct route4_context *context,
                                                      u32 *flow_mark,
                                                      struct wan_egress_dispatch *disp) {
    struct route4_cache_value target = {0};
    if (!rt_cache_lookup_v4(context->saddr, context->daddr, context->sport, context->dport,
                            context->l4_protocol, &target)) {
        return WAN_SEARCH_MISS;
    }

    if (target.is_pinned) {
        if (target.ifindex == 0) {
            return WAN_SEARCH_DROP;
        }
        disp->ifindex = target.ifindex;
        disp->link_chain_id = target.link_chain_id;
        disp->vlan_id = 0;
        disp->has_mac = target.has_mac;
        disp->is_docker = target.is_docker;
        disp->allow_docker_vlan = 0;
        return WAN_SEARCH_DISPATCH;
    }

    if (target.ifindex != 0) {
        *flow_mark = target.mark_value;
        tc_apply_qos_priority(skb, target.qos);
        skb_set_mark(skb, target.mark_value);
        disp->ifindex = target.ifindex;
        disp->link_chain_id = target.link_chain_id;
        disp->vlan_id = route_flow_mark_vlan_id(target.mark_value);
        disp->has_mac = target.has_mac;
        disp->is_docker = target.is_docker;
        disp->allow_docker_vlan = 1;
        return WAN_SEARCH_DISPATCH;
    }

    return WAN_SEARCH_MISS;
}

static __noinline int tc_route4_wan_egress_cold(struct __sk_buff *skb, struct route4_context *ctx,
                                                bool run_verdict, u32 *flow_mark_io,
                                                struct wan_egress_dispatch *disp) {
    int ret = tc_route4_lan_redirect_check_in_wan_egress(skb, current_l3_offset, ctx);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct rt_cache_lan_epoch epoch = rt_cache_snapshot_lan_epoch();
    u32 flow_mark = *flow_mark_io;
    bool force_l2 = false;
    u8 qos = 0;
    if (run_verdict) {
        ret = route4_flow_verdict(skb, current_l3_offset, ctx, &flow_mark, &qos, &force_l2);
        if (ret != TC_ACT_OK) {
            return ret;
        }
        *flow_mark_io = flow_mark;
        tc_apply_qos_priority(skb, qos);
        skb_set_mark(skb, flow_mark);
    } else {
        // Already classified upstream (LAN path); preserve the tin minor it
        // wrote into skb->priority.
        qos = (u8)(skb->priority & 0xF);
    }

    const u32 resolved_flow_id = get_flow_id(flow_mark);
    struct route4_target_info picked = {0};
    bool use_l2 = false;

    if (unlikely(!route4_pick_target(resolved_flow_id, ctx, &picked, &use_l2))) {
        if (resolved_flow_id == 0) {
            ld_from_wan_log("DROP default flow v4, no target for: %pI4 -> %pI4", &ctx->saddr,
                            &ctx->daddr);
            return TC_ACT_SHOT;
        }
        ld_from_wan_log("DROP flow_id v4: %d, ip: %pI4 -> %pI4", resolved_flow_id, &ctx->saddr,
                        &ctx->daddr);
        return TC_ACT_SHOT;
    }

    // Record the selected egress target BEFORE returning to `bpf_tail_call`
    // (which never returns on same-device dispatch), pinning local/forwarded
    // egress flows to the chosen WAN chain across multipath default routes.
    route4_set_cache_in_lan_checked(ctx, flow_mark, qos, &picked, use_l2 || force_l2, epoch);

    disp->ifindex = picked.ifindex;
    disp->link_chain_id = picked.link_chain_id;
    disp->vlan_id = get_flow_vlan_id(resolved_flow_id);
    disp->has_mac = picked.has_mac;
    disp->is_docker = picked.is_docker;
    disp->allow_docker_vlan = 1;
    return WAN_COLD_DISPATCH;
}

static __always_inline int
tc_route6_dispatch_wan_egress_target(struct __sk_buff *skb,
                                     const struct wan_egress_dispatch *disp) {
    if (disp->ifindex != skb->ifindex) {
        if (current_l3_offset == 0 && disp->has_mac) {
            if (prepend_dummy_mac_v6(skb) != 0) {
                ld_from_wan_log("add dummy_mac fail");
                return TC_ACT_SHOT;
            }
        }

        if (disp->allow_docker_vlan && disp->is_docker) {
            int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, disp->vlan_id);
            if (ret) ld_from_wan_log("bpf_skb_vlan_push error");
            return bpf_redirect(disp->ifindex, 0);
        }

        // The target link's egress root owns the Ethernet rewrite.
        tc_cb_mark_forwarded(skb, disp->link_chain_id);
        return bpf_redirect(disp->ifindex, 0);
    }

    bpf_tail_call(skb, &tc_wan_egress_roots, disp->link_chain_id);
    return TC_ACT_SHOT;
}

static __noinline int tc_route6_wan_egress_search_sub(struct __sk_buff *skb,
                                                      const struct route6_context *context,
                                                      u32 *flow_mark,
                                                      struct wan_egress_dispatch *disp) {
    struct route6_cache_value target = {0};
    if (!rt_cache_lookup_v6(&context->saddr, &context->daddr, context->sport, context->dport,
                            context->l4_protocol, &target)) {
        return WAN_SEARCH_MISS;
    }

    if (target.is_pinned) {
        if (target.ifindex == 0) {
            return WAN_SEARCH_DROP;
        }
        disp->ifindex = target.ifindex;
        disp->link_chain_id = target.link_chain_id;
        disp->vlan_id = 0;
        disp->has_mac = target.has_mac;
        disp->is_docker = target.is_docker;
        disp->allow_docker_vlan = 0;
        return WAN_SEARCH_DISPATCH;
    }

    if (target.ifindex != 0) {
        *flow_mark = target.mark_value;
        tc_apply_qos_priority(skb, target.qos);
        skb_set_mark(skb, target.mark_value);
        disp->ifindex = target.ifindex;
        disp->link_chain_id = target.link_chain_id;
        disp->vlan_id = route_flow_mark_vlan_id(target.mark_value);
        disp->has_mac = target.has_mac;
        disp->is_docker = target.is_docker;
        disp->allow_docker_vlan = 1;
        return WAN_SEARCH_DISPATCH;
    }

    return WAN_SEARCH_MISS;
}

static __noinline int tc_route6_wan_egress_cold(struct __sk_buff *skb, struct route6_context *ctx,
                                                bool run_verdict, u32 *flow_mark_io,
                                                struct wan_egress_dispatch *disp) {
    int ret = tc_route6_lan_redirect_check_in_wan_egress(skb, current_l3_offset, ctx);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct rt_cache_lan_epoch epoch = rt_cache_snapshot_lan_epoch();
    u32 flow_mark = *flow_mark_io;
    bool force_l2 = false;
    u8 qos = 0;
    if (run_verdict) {
        ret = route6_flow_verdict(skb, current_l3_offset, ctx, &flow_mark, &qos, &force_l2);
        if (ret != TC_ACT_OK) {
            return ret;
        }
        *flow_mark_io = flow_mark;
        tc_apply_qos_priority(skb, qos);
        skb_set_mark(skb, flow_mark);
    } else {
        qos = (u8)(skb->priority & 0xF);
    }

    const u32 resolved_flow_id = get_flow_id(flow_mark);
    struct route6_target_info picked = {0};
    bool use_l2 = false;
    if (unlikely(!route6_pick_target(resolved_flow_id, ctx, &picked, &use_l2))) {
        if (resolved_flow_id == 0) {
            ld_from_wan_log("DROP default flow v6, no target");
            return TC_ACT_SHOT;
        }
        ld_from_wan_log("DROP flow_id v6: %d", resolved_flow_id);
        return TC_ACT_SHOT;
    }

    route6_set_cache_in_lan_checked(ctx, flow_mark, qos, &picked, use_l2 || force_l2, epoch);

    disp->ifindex = picked.ifindex;
    disp->link_chain_id = picked.link_chain_id;
    disp->vlan_id = get_flow_vlan_id(resolved_flow_id);
    disp->has_mac = picked.has_mac;
    disp->is_docker = picked.is_docker;
    disp->allow_docker_vlan = 1;
    return WAN_COLD_DISPATCH;
}

// ── route workers ──

SEC("tc/egress")
int tc_route4_wan_egress(struct __sk_buff *skb) {
    int ret = 0;
    u32 flow_mark = skb_mark(skb);
    struct route4_context context = {0};
    struct route_view view = {0};

    ret = scan_route_packet(skb, current_l3_offset, &view);
    if (ret == TC_ACT_SHOT) {
        return TC_ACT_SHOT;
    }
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    ret = route4_read_context_from_scan(skb, &view, &context);
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    if (unlikely(is_broadcast_ip4(context.daddr))) {
        return TC_ACT_UNSPEC;
    }

    struct wan_egress_dispatch disp = {0};
    int sret = tc_route4_wan_egress_search_sub(skb, &context, &flow_mark, &disp);
    if (sret == WAN_SEARCH_DROP) return TC_ACT_SHOT;
    if (sret == WAN_SEARCH_DISPATCH) {
        route4_frag_cache_store_first(&context);
        return tc_route4_dispatch_wan_egress_target(skb, &disp);
    }

    ret = tc_route4_wan_egress_cold(skb, &context, true, &flow_mark, &disp);
    if (ret != WAN_COLD_DISPATCH) {
        return ret;
    }

    route4_frag_cache_store_first(&context);
    return tc_route4_dispatch_wan_egress_target(skb, &disp);
}

SEC("tc/egress")
int tc_route4_wan_direct_egress(struct __sk_buff *skb) {
    int ret = 0;
    u32 flow_mark = skb_mark(skb);
    struct route4_context context = {0};
    struct route_view view = {0};

    ret = scan_route_packet(skb, current_l3_offset, &view);
    if (ret == TC_ACT_SHOT) {
        return TC_ACT_SHOT;
    }
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    ret = route4_read_context_from_scan(skb, &view, &context);
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    if (unlikely(is_broadcast_ip4(context.daddr))) {
        return TC_ACT_UNSPEC;
    }

    struct wan_egress_dispatch disp = {0};
    int sret = tc_route4_wan_egress_search_sub(skb, &context, &flow_mark, &disp);
    if (sret == WAN_SEARCH_DROP) return TC_ACT_SHOT;
    if (sret == WAN_SEARCH_DISPATCH) {
        route4_frag_cache_store_first(&context);
        return tc_route4_dispatch_wan_egress_target(skb, &disp);
    }

    ret = tc_route4_wan_egress_cold(skb, &context, false, &flow_mark, &disp);
    if (ret != WAN_COLD_DISPATCH) {
        return ret;
    }

    route4_frag_cache_store_first(&context);
    return tc_route4_dispatch_wan_egress_target(skb, &disp);
}

SEC("tc/egress")
int tc_route6_wan_egress(struct __sk_buff *skb) {
    int ret = 0;
    u32 flow_mark = skb_mark(skb);
    struct route6_context context = {0};
    struct route_view view = {0};

    ret = scan_route_packet(skb, current_l3_offset, &view);
    if (ret == TC_ACT_SHOT) {
        return TC_ACT_SHOT;
    }
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    ret = route6_read_context_from_scan(skb, &view, &context);
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    if (unlikely(is_broadcast_ip6(context.daddr.in6_u.u6_addr8))) {
        return TC_ACT_UNSPEC;
    }

    struct wan_egress_dispatch disp = {0};
    int sret = tc_route6_wan_egress_search_sub(skb, &context, &flow_mark, &disp);
    if (sret == WAN_SEARCH_DROP) return TC_ACT_SHOT;
    if (sret == WAN_SEARCH_DISPATCH) {
        route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
        return tc_route6_dispatch_wan_egress_target(skb, &disp);
    }

    ret = tc_route6_wan_egress_cold(skb, &context, true, &flow_mark, &disp);
    if (ret != WAN_COLD_DISPATCH) {
        return ret;
    }

    route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
    return tc_route6_dispatch_wan_egress_target(skb, &disp);
}

SEC("tc/egress")
int tc_route6_wan_direct_egress(struct __sk_buff *skb) {
    int ret = 0;
    u32 flow_mark = skb_mark(skb);
    struct route6_context context = {0};
    struct route_view view = {0};

    ret = scan_route_packet(skb, current_l3_offset, &view);
    if (ret == TC_ACT_SHOT) {
        return TC_ACT_SHOT;
    }
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    ret = route6_read_context_from_scan(skb, &view, &context);
    if (ret != TC_ACT_OK) {
        return TC_ACT_OK;
    }

    if (unlikely(is_broadcast_ip6(context.daddr.in6_u.u6_addr8))) {
        return TC_ACT_UNSPEC;
    }

    struct wan_egress_dispatch disp = {0};
    int sret = tc_route6_wan_egress_search_sub(skb, &context, &flow_mark, &disp);
    if (sret == WAN_SEARCH_DROP) return TC_ACT_SHOT;
    if (sret == WAN_SEARCH_DISPATCH) {
        route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
        return tc_route6_dispatch_wan_egress_target(skb, &disp);
    }

    ret = tc_route6_wan_egress_cold(skb, &context, false, &flow_mark, &disp);
    if (ret != WAN_COLD_DISPATCH) {
        return ret;
    }

    route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
    return tc_route6_dispatch_wan_egress_target(skb, &disp);
}

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 4);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(__u32));
    __array(values, int());
} ls_wan_e_tails SEC(".maps") = {
    .values =
        {
            [TC_EGRESS_V4_SLOT] = (void *)&tc_route4_wan_egress,
            [TC_EGRESS_V6_SLOT] = (void *)&tc_route6_wan_egress,
            [TC_EGRESS_DIRECT_V4_SLOT] = (void *)&tc_route4_wan_direct_egress,
            [TC_EGRESS_DIRECT_V6_SLOT] = (void *)&tc_route6_wan_direct_egress,
        },
};

SEC("tc/egress")
int tc_wan_egress_route(struct __sk_buff *skb) {
    // A neighbour-resolved frame can re-enter this same egress hook.
    if (skb->cb[2] == TC_CB_NEIGH4_REDIRECT && skb->cb[4] == skb->ifindex) {
        // When ARP releases a queued skb, Linux can rebuild L2 from the old
        // dst_entry left by the original egress route. Apply the now-resolved
        // neighbour once on this device without running policy stages again.
        if ((skb->cb[0] & TC_CB_REROUTED) && skb->cb[3]) {
            skb->cb[0] &= ~TC_CB_REROUTED;
            struct bpf_redir_neigh nh = {.nh_family = AF_INET, .ipv4_nh = skb->cb[3]};
            return bpf_redirect_neigh(skb->ifindex, &nh, sizeof(nh), 0);
        }
        skb->cb[2] = 0;
        return TC_ACT_UNSPEC;
    }

    // Already routed by a landscape pick_wan: enter the target link's
    // chain directly, the decision (and its chain id) travels in cb.
    if (tc_cb_forwarded(skb)) {
        u32 chain = tc_cb_chain(skb);
        bpf_tail_call(skb, &tc_wan_egress_roots, chain);
        ld_from_wan_log("WAN-E ROOT-TAIL-FAILED chain %u", chain);
        return TC_ACT_SHOT;
    }

    bool is_ipv4;
    int ret;

    // Host-originated traffic with a direct chain assignment: SO_MARK in a
    // SkipRoute layout (bits 0-15 = chain id). SkipRouteAndStage also
    // bypasses the policy stages (e.g. the DHCPv6-PD socket of a native
    // PPPoE link); SkipRoute keeps them for WAN-link probing. Both still
    // ride the chain's terminal (PPP encapsulation) and exit.
    u32 mark = skb_mark(skb);
    if (unlikely(is_skip_all(mark))) {
        // Raw/pre-IP control frames: bypass the whole landscape chain and
        // let the kernel send the frame on the bound device.
        return TC_ACT_OK;
    }
    if (unlikely(is_skip_route(mark))) {
        u32 chain = get_skip_route_chain_id(mark);
        bpf_tail_call(skb, &tc_wan_egress_roots, chain);
        ld_from_wan_log("skip-route root tail failed chain %u; passing", chain);
        return TC_ACT_UNSPEC;
    }

    if (likely(current_l3_offset > 0)) {
        ret = is_broadcast_mac(skb);
        if (unlikely(ret != TC_ACT_OK)) {
            return TC_ACT_UNSPEC;
        }
    }

    ret = current_pkg_type(skb, current_l3_offset, &is_ipv4);
    if (unlikely(ret != TC_ACT_OK)) {
        return TC_ACT_OK;
    }

    // LAN-originated forwarded handoff: when an earlier stage already finalized
    // a terminal flow action (FLOW_REDIRECT / FLOW_DIRECT / FLOW_DROP /
    // FLOW_ALLOW_REUSE), skip re-running flow_verdict and hand the preserved
    // mark straight to pick_wan. Forwarded frames still carrying FLOW_KEEP_GOING
    // (e.g. Docker/container bridge traffic with SO_MARK = flow_id or mark = 0,
    // which bypassed LAN TC/XDP) fall through to TC_EGRESS_V4/6_SLOT so
    // flow_match_map, flow4/6_ip_map (including allow_reuse_port / NAT1),
    // flow4/6_dns_map, and L4 rules still apply.
    if (likely(skb->ingress_ifindex != 0 && get_flow_action(mark) != FLOW_KEEP_GOING)) {
        if (is_ipv4) {
            bpf_tail_call_static(skb, &ls_wan_e_tails, TC_EGRESS_DIRECT_V4_SLOT);
            bpf_printk("bpf_tail_call_static error");
        } else {
            bpf_tail_call_static(skb, &ls_wan_e_tails, TC_EGRESS_DIRECT_V6_SLOT);
            bpf_printk("bpf_tail_call_static error");
        }
    }

    // Locally originated: resolve the flow target (or the default one)
    // and either redirect cross-WAN or enter this link's chain from the
    // slot target.
    if (is_ipv4) {
        bpf_tail_call_static(skb, &ls_wan_e_tails, TC_EGRESS_V4_SLOT);
        bpf_printk("bpf_tail_call_static error");
    } else {
        bpf_tail_call_static(skb, &ls_wan_e_tails, TC_EGRESS_V6_SLOT);
        bpf_printk("bpf_tail_call_static error");
    }

    return TC_ACT_SHOT;
}
