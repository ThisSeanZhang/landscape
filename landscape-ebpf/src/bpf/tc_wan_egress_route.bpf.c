#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"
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

static __always_inline int
tc_route4_dispatch_wan_egress_target(struct __sk_buff *skb, u32 current_l3_offset,
                                     u32 target_ifindex, u8 has_mac, u8 is_docker,
                                     u16 link_chain_id, u16 vlan_id, bool allow_docker_vlan) {
    if (target_ifindex != skb->ifindex) {
        if (current_l3_offset == 0 && has_mac) {
            if (prepend_dummy_mac(skb, is_docker) != 0) {
                ld_from_wan_log("add dummy_mac fail");
                return TC_ACT_SHOT;
            }
        }

        if (allow_docker_vlan && is_docker) {
            int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, vlan_id);
            if (ret) ld_from_wan_log("bpf_skb_vlan_push error");
            return bpf_redirect(target_ifindex, 0);
        }

        // The target link's egress root owns the Ethernet rewrite and the
        // neighbour fallback. Mark the cross-link handoff and let the
        // target egress hook enter that root.
        tc_cb_mark_forwarded(skb, link_chain_id);
        skb->cb[0] |= TC_CB_REROUTED;
        return bpf_redirect(target_ifindex, 0);
    }

    bpf_tail_call(skb, &tc_wan_egress_roots, link_chain_id);
    return TC_ACT_SHOT;
}

static __always_inline bool
tc_route4_search_cache_in_wan_egress(struct __sk_buff *skb, u32 current_l3_offset,
                                     const struct route4_context *context, u32 *flow_mark,
                                     int *verdict_out) {
    struct route4_cache_value target = {0};
    if (!rt_cache_lookup_v4(context->saddr, context->daddr, 0, 0, 0, &target)) {
        return false;
    }

    if (target.is_pinned) {
        if (target.ifindex == 0) {
            *verdict_out = TC_ACT_SHOT;
            return true;
        }
        *verdict_out = tc_route4_dispatch_wan_egress_target(skb, current_l3_offset, target.ifindex,
                                                            target.has_mac, target.is_docker,
                                                            target.link_chain_id, 0, false);
        return true;
    }

    if (target.ifindex != 0) {
        *flow_mark = target.mark_value;
        skb_set_mark(skb, target.mark_value);
        *verdict_out = tc_route4_dispatch_wan_egress_target(
            skb, current_l3_offset, target.ifindex, target.has_mac, target.is_docker,
            target.link_chain_id, route_flow_mark_vlan_id(target.mark_value), true);
        return true;
    }

    return false;
}

static __always_inline int
tc_route4_pick_wan_in_wan_egress(struct __sk_buff *skb, u32 current_l3_offset,
                                 const struct route4_context *context, const u32 flow_id,
                                 struct route4_target_info *target_info) {
    const u32 resolved_flow_id = get_flow_id(flow_id);

    if (unlikely(!route4_pick_target(resolved_flow_id, context->daddr, target_info))) {
        if (resolved_flow_id == 0) {
            ld_from_wan_log("DROP default flow v4, no target for: %pI4 -> %pI4", &context->saddr,
                            &context->daddr);
            return TC_ACT_SHOT;
        }
        ld_from_wan_log("DROP flow_id v4: %d, ip: %pI4 -> %pI4", resolved_flow_id, &context->saddr,
                        &context->daddr);
        return TC_ACT_SHOT;
    }

    if (target_info->ifindex != skb->ifindex && current_l3_offset == 0 && target_info->has_mac) {
        if (prepend_dummy_mac(skb, target_info->is_docker) != 0) {
            ld_from_wan_log("add dummy_mac fail");
            return TC_ACT_SHOT;
        }
        current_l3_offset = 14;
    }

    // Record the selected egress target BEFORE `bpf_tail_call` (which never
    // returns on same-device dispatch), pinning local/forwarded egress flows
    // to the chosen WAN chain across multipath default routes.
    route4_set_cache_in_lan(context, flow_id, target_info);

    return tc_route4_dispatch_wan_egress_target(
        skb, current_l3_offset, target_info->ifindex, target_info->has_mac, target_info->is_docker,
        target_info->link_chain_id, get_flow_vlan_id(resolved_flow_id), true);
}

static __always_inline int
tc_route6_dispatch_wan_egress_target(struct __sk_buff *skb, u32 current_l3_offset,
                                     u32 target_ifindex, u8 has_mac, u8 is_docker,
                                     u16 link_chain_id, u16 vlan_id, bool allow_docker_vlan) {
    if (target_ifindex != skb->ifindex) {
        if (current_l3_offset == 0 && has_mac) {
            if (prepend_dummy_mac_v6(skb) != 0) {
                ld_from_wan_log("add dummy_mac fail");
                return TC_ACT_SHOT;
            }
        }

        if (allow_docker_vlan && is_docker) {
            int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, vlan_id);
            if (ret) ld_from_wan_log("bpf_skb_vlan_push error");
            return bpf_redirect(target_ifindex, 0);
        }

        // The target link's egress root owns the Ethernet rewrite.
        tc_cb_mark_forwarded(skb, link_chain_id);
        return bpf_redirect(target_ifindex, 0);
    }

    bpf_tail_call(skb, &tc_wan_egress_roots, link_chain_id);
    return TC_ACT_SHOT;
}

static __always_inline bool
tc_route6_search_cache_in_wan_egress(struct __sk_buff *skb, u32 current_l3_offset,
                                     const struct route6_context *context, u32 *flow_mark,
                                     int *verdict_out) {
    struct route6_cache_value target = {0};
    if (!rt_cache_lookup_v6(&context->saddr, &context->daddr, 0, 0, 0, &target)) {
        return false;
    }

    if (target.is_pinned) {
        if (target.ifindex == 0) {
            *verdict_out = TC_ACT_SHOT;
            return true;
        }
        *verdict_out = tc_route6_dispatch_wan_egress_target(skb, current_l3_offset, target.ifindex,
                                                            target.has_mac, target.is_docker,
                                                            target.link_chain_id, 0, false);
        return true;
    }

    if (target.ifindex != 0) {
        *flow_mark = target.mark_value;
        skb_set_mark(skb, target.mark_value);
        *verdict_out = tc_route6_dispatch_wan_egress_target(
            skb, current_l3_offset, target.ifindex, target.has_mac, target.is_docker,
            target.link_chain_id, route_flow_mark_vlan_id(target.mark_value), true);
        return true;
    }

    return false;
}

static __always_inline int
tc_route6_pick_wan_in_wan_egress(struct __sk_buff *skb, u32 current_l3_offset,
                                 const struct route6_context *context, const u32 flow_id,
                                 struct route6_target_info *target_info) {
    const u32 resolved_flow_id = get_flow_id(flow_id);

    if (unlikely(!route6_pick_target(resolved_flow_id, &context->daddr, target_info))) {
        if (resolved_flow_id == 0) {
            ld_from_wan_log("DROP default flow v6, no target");
            return TC_ACT_SHOT;
        }
        ld_from_wan_log("DROP flow_id v6: %d", resolved_flow_id);
        return TC_ACT_SHOT;
    }

    if (target_info->ifindex != skb->ifindex && current_l3_offset == 0 && target_info->has_mac) {
        if (prepend_dummy_mac_v6(skb) != 0) {
            ld_from_wan_log("add dummy_mac fail");
            return TC_ACT_SHOT;
        }
        current_l3_offset = 14;
    }

    route6_set_cache_in_lan(context, flow_id, target_info);

    return tc_route6_dispatch_wan_egress_target(
        skb, current_l3_offset, target_info->ifindex, target_info->has_mac, target_info->is_docker,
        target_info->link_chain_id, get_flow_vlan_id(resolved_flow_id), true);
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

    if (tc_route4_search_cache_in_wan_egress(skb, current_l3_offset, &context, &flow_mark, &ret)) {
        return ret;
    }

    ret = tc_route4_lan_redirect_check_in_wan_egress(skb, current_l3_offset, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    ret = route4_flow_verdict(skb, current_l3_offset, &context, &flow_mark);
    if (ret != TC_ACT_OK) {
        return ret;
    }
    skb_set_mark(skb, flow_mark);

    struct route4_target_info picked = {0};
    ret = tc_route4_pick_wan_in_wan_egress(skb, current_l3_offset, &context, flow_mark, &picked);

    return ret;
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

    if (tc_route4_search_cache_in_wan_egress(skb, current_l3_offset, &context, &flow_mark, &ret)) {
        return ret;
    }

    ret = tc_route4_lan_redirect_check_in_wan_egress(skb, current_l3_offset, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route4_target_info picked = {0};
    ret = tc_route4_pick_wan_in_wan_egress(skb, current_l3_offset, &context, flow_mark, &picked);

    return ret;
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

    if (tc_route6_search_cache_in_wan_egress(skb, current_l3_offset, &context, &flow_mark, &ret)) {
        return ret;
    }

    ret = tc_route6_lan_redirect_check_in_wan_egress(skb, current_l3_offset, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    ret = route6_flow_verdict(skb, current_l3_offset, &context, &flow_mark);
    if (ret != TC_ACT_OK) {
        return ret;
    }
    skb_set_mark(skb, flow_mark);

    struct route6_target_info picked = {0};
    ret = tc_route6_pick_wan_in_wan_egress(skb, current_l3_offset, &context, flow_mark, &picked);

    return ret;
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

    if (tc_route6_search_cache_in_wan_egress(skb, current_l3_offset, &context, &flow_mark, &ret)) {
        return ret;
    }

    ret = tc_route6_lan_redirect_check_in_wan_egress(skb, current_l3_offset, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route6_target_info picked = {0};
    ret = tc_route6_pick_wan_in_wan_egress(skb, current_l3_offset, &context, flow_mark, &picked);

    return ret;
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

    // LAN-originated forwarded handoff: traffic from LAN ifaces without
    // an XDP fast path arrives here through the TC redirect.  The LAN
    // side already ran its flow verdict and stamped the mark, so the
    // direct workers skip the verdict and hand the preserved flow id to
    // pick_wan (flow-0 default slots when the mark carries none).
    if (likely(skb->ingress_ifindex != 0)) {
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
