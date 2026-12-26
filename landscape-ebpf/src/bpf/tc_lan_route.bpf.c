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
#include "route/neigh_learn.h"

#include "chain/tc_cb.h"

char LICENSE[] SEC("license") = "GPL";

// The member has already verified the inner EtherType for tagged frames.
// Read the offset independently of protocol detection, keeping a bounded
// packet offset even after the parser pulls a non-linear skb.
static __always_inline int lan_route_scan(struct __sk_buff *skb, u8 family,
                                          struct route_view *view) {
    view->l3_protocol = family;
    if (!(skb->cb[3] & TC_LAN_TAG_PRESENT)) {
        int ret = current_l3_protocol(skb, tc_cb_l3_offset(skb), &view->l3_protocol);
        if (ret != TC_ACT_OK) return ret;
    }
    view->l3_offset = (*(volatile u32 *)&skb->cb[1]) & 0xff;
    return TC_ACT_OK;
}

static __always_inline int lan_ingress_finish(struct __sk_buff *skb, int action) {
    skb->cb[3] = 0;
    skb->cb[4] = 0;
    return action;
}

static __always_inline int tc_route4_pick_wan_in_lan(struct __sk_buff *skb, u32 current_l3_offset,
                                                     const struct route4_context *context,
                                                     const u32 flow_id,
                                                     struct route4_target_info *target_info,
                                                     bool *use_l2_out) {
    const u32 resolved_flow_id = get_flow_id(flow_id);

    if (unlikely(!route4_pick_target(resolved_flow_id, context, target_info, use_l2_out))) {
        if (resolved_flow_id == 0) {
            ld_from_lan_log("DROP default flow v4, no target for: %pI4 -> %pI4", &context->saddr,
                            &context->daddr);
            return TC_ACT_SHOT;
        }
        ld_from_lan_log("DROP flow_id v4: %d, ip: %pI4 -> %pI4", resolved_flow_id, &context->saddr,
                        &context->daddr);
        return TC_ACT_SHOT;
    }

    bool different_link = target_info->ifindex != skb->ingress_ifindex;
    if (different_link && current_l3_offset == 0 && target_info->has_mac &&
        prepend_dummy_mac(skb, route_target_kind_is_container(target_info->target_kind)))
        return TC_ACT_SHOT;

    return lan_redirect_wan(
        skb, target_info->ifindex, target_info->link_chain_id,
        different_link && route_target_kind_is_container(target_info->target_kind), flow_id);
}

static __always_inline int tc_route6_pick_wan_in_lan(struct __sk_buff *skb, u32 current_l3_offset,
                                                     const struct route6_context *context,
                                                     const u32 flow_id,
                                                     struct route6_target_info *target_info,
                                                     bool *use_l2_out) {
    const u32 resolved_flow_id = get_flow_id(flow_id);

    if (unlikely(!route6_pick_target(resolved_flow_id, context, target_info, use_l2_out))) {
        if (resolved_flow_id == 0) {
            ld_from_lan_log("DROP default flow v6, no target");
            return TC_ACT_SHOT;
        }
        ld_from_lan_log("DROP flow_id v6: %d", resolved_flow_id);
        return TC_ACT_SHOT;
    }

    bool different_link = target_info->ifindex != skb->ingress_ifindex;
    if (different_link && current_l3_offset == 0 && target_info->has_mac &&
        prepend_dummy_mac_v6(skb))
        return TC_ACT_SHOT;

    return lan_redirect_wan(
        skb, target_info->ifindex, target_info->link_chain_id,
        different_link && route_target_kind_is_container(target_info->target_kind), flow_id);
}

static __always_inline int route4_lan_ingress(struct __sk_buff *skb) {
    u32 current_l3_offset = tc_cb_l3_offset(skb);
    int ret = 0;
    u32 flow_mark = skb_mark(skb);
    struct route4_context context = {0};
    struct route_view view = {0};

    ret = lan_route_scan(skb, LANDSCAPE_IPV4_TYPE, &view);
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

    ret = route4_search_cache_in_lan(skb, current_l3_offset, &context, &flow_mark);
    if (ret != TC_ACT_OK) {
        if (ret == TC_ACT_REDIRECT) route4_frag_cache_store_first(&context);
        skb_set_mark(skb, flow_mark);
        return ret;
    }

    u32 lan_ifindex = skb->cb[4];
    learn_src_ip4_vmac_tc(skb, &context, current_l3_offset, lan_ifindex);

    ret = tc_route4_lan_redirect_check_in_lan(skb, current_l3_offset, &context, lan_ifindex);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct rt_cache_lan_epoch epoch = rt_cache_snapshot_lan_epoch();
    bool force_l2 = false;
    u8 qos = 0;
    ret = route4_flow_verdict(skb, current_l3_offset, &context, &flow_mark, &qos, &force_l2);
    if (ret != TC_ACT_OK) {
        return ret;
    }
    tc_apply_qos_priority(skb, qos);
    skb_set_mark(skb, flow_mark);

    struct route4_target_info picked = {0};
    bool use_l2 = false;
    ret = tc_route4_pick_wan_in_lan(skb, current_l3_offset, &context, flow_mark, &picked, &use_l2);

    if (ret == TC_ACT_REDIRECT) {
        route4_frag_cache_store_first(&context);
        route4_set_cache_in_lan_checked(&context, flow_mark, qos, &picked, use_l2 || force_l2,
                                        epoch);
    }
    return ret;
}

static __noinline int tc_route6_lan_search_sub(struct __sk_buff *skb,
                                               const struct route6_context *ctx, u32 *flow_mark) {
    return route6_search_cache_in_lan(skb, tc_cb_l3_offset(skb), ctx, flow_mark);
}

static __noinline int tc_route6_lan_ingress_cold(struct __sk_buff *skb, struct route6_context *ctx,
                                                 u32 *flow_mark_io, bool *did_redirect_out) {
    int ret;
    u32 current_l3_offset = tc_cb_l3_offset(skb);
    u32 flow_mark = *flow_mark_io;

    u32 lan_ifindex = skb->cb[4];
    learn_src_ip6_vmac_tc(skb, ctx, current_l3_offset, lan_ifindex);

    ret = tc_route6_lan_redirect_check_in_lan(skb, current_l3_offset, ctx, lan_ifindex);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct rt_cache_lan_epoch epoch = rt_cache_snapshot_lan_epoch();
    bool force_l2 = false;
    u8 qos = 0;
    ret = route6_flow_verdict(skb, current_l3_offset, ctx, &flow_mark, &qos, &force_l2);
    if (ret != TC_ACT_OK) {
        return ret;
    }
    *flow_mark_io = flow_mark;
    tc_apply_qos_priority(skb, qos);
    skb_set_mark(skb, flow_mark);

    struct route6_target_info picked = {0};
    bool use_l2 = false;
    ret = tc_route6_pick_wan_in_lan(skb, current_l3_offset, ctx, flow_mark, &picked, &use_l2);
    if (ret == TC_ACT_REDIRECT) {
        *did_redirect_out = true;
        route6_set_cache_in_lan_checked(ctx, flow_mark, qos, &picked, use_l2 || force_l2, epoch);
    }
    return ret;
}

static __always_inline int route6_lan_ingress(struct __sk_buff *skb) {
    int ret = 0;
    u32 flow_mark = skb_mark(skb);
    struct route6_context context = {0};
    struct route_view view = {0};

    ret = lan_route_scan(skb, LANDSCAPE_IPV6_TYPE, &view);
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

    ret = tc_route6_lan_search_sub(skb, &context, &flow_mark);
    if (ret != TC_ACT_OK) {
        if (ret == TC_ACT_REDIRECT)
            route6_frag_cache_store_first_tc(skb, tc_cb_l3_offset(skb), &context);
        skb_set_mark(skb, flow_mark);
        return ret;
    }

    bool did_redirect = false;
    ret = tc_route6_lan_ingress_cold(skb, &context, &flow_mark, &did_redirect);
    if (did_redirect) {
        route6_frag_cache_store_first_tc(skb, tc_cb_l3_offset(skb), &context);
    }
    return ret;
}

SEC("tc/ingress")
int tc_route4_lan_ingress(struct __sk_buff *skb) {
    return lan_ingress_finish(skb, route4_lan_ingress(skb));
}

SEC("tc/ingress")
int tc_route6_lan_ingress(struct __sk_buff *skb) {
    return lan_ingress_finish(skb, route6_lan_ingress(skb));
}
