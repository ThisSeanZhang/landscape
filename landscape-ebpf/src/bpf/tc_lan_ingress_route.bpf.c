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
#include "chain/tc_handoff.h"

char LICENSE[] SEC("license") = "GPL";

const volatile u32 current_l3_offset = 14;

#define TC_LAN_INGRESS_V4_SLOT 0
#define TC_LAN_INGRESS_V6_SLOT 1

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

    if (target_info->ifindex != skb->ingress_ifindex) {
        if (current_l3_offset == 0 && target_info->has_mac) {
            if (prepend_dummy_mac(skb, target_info->is_docker) != 0) {
                ld_from_lan_log("add dummy_mac fail");
                return TC_ACT_SHOT;
            }
        }

        if (target_info->is_docker) {
            int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, get_flow_vlan_id(resolved_flow_id));
            if (ret) ld_from_lan_log("bpf_skb_vlan_push error");
            return bpf_redirect(target_info->ifindex, 0);
        }
    }

    // The target link's from-LAN root owns the Ethernet rewrite and the
    // neighbour fallback.  LAN ingress only selects the link and hands the
    // packet to that link's egress chain.
    tc_cb_mark_forwarded(skb, target_info->link_chain_id);
    return bpf_redirect(target_info->ifindex, 0);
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

    if (target_info->ifindex != skb->ingress_ifindex) {
        if (current_l3_offset == 0 && target_info->has_mac) {
            if (prepend_dummy_mac_v6(skb) != 0) {
                ld_from_lan_log("add dummy_mac fail");
                return TC_ACT_SHOT;
            }
        }

        if (target_info->is_docker) {
            int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, get_flow_vlan_id(resolved_flow_id));
            if (ret) ld_from_lan_log("bpf_skb_vlan_push error");
            return bpf_redirect(target_info->ifindex, 0);
        }
    }

    // The target link's from-LAN root owns the Ethernet rewrite.
    tc_cb_mark_forwarded(skb, target_info->link_chain_id);
    return bpf_redirect(target_info->ifindex, 0);
}

SEC("tc/ingress")
int tc_route4_lan_ingress(struct __sk_buff *skb) {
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

    ret = route4_search_cache_in_lan(skb, current_l3_offset, &context, &flow_mark);
    if (ret != TC_ACT_OK) {
        if (ret == TC_ACT_REDIRECT) route4_frag_cache_store_first(&context);
        skb_set_mark(skb, flow_mark);
        return ret;
    }

    learn_src_ip_mac_v4_tc(skb, &context, current_l3_offset);

    ret = tc_route4_lan_redirect_check_in_lan(skb, current_l3_offset, &context);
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
    return route6_search_cache_in_lan(skb, current_l3_offset, ctx, flow_mark);
}

static __noinline int tc_route6_lan_ingress_cold(struct __sk_buff *skb, struct route6_context *ctx,
                                                 u32 *flow_mark_io, bool *did_redirect_out) {
    int ret;
    u32 flow_mark = *flow_mark_io;

    learn_src_ip_mac_v6_tc(skb, ctx, current_l3_offset);

    ret = tc_route6_lan_redirect_check_in_lan(skb, current_l3_offset, ctx);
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

SEC("tc/ingress")
int tc_route6_lan_ingress(struct __sk_buff *skb) {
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

    ret = tc_route6_lan_search_sub(skb, &context, &flow_mark);
    if (ret != TC_ACT_OK) {
        if (ret == TC_ACT_REDIRECT)
            route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
        skb_set_mark(skb, flow_mark);
        return ret;
    }

    bool did_redirect = false;
    ret = tc_route6_lan_ingress_cold(skb, &context, &flow_mark, &did_redirect);
    if (did_redirect) {
        route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
    }
    return ret;
}

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 2);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(__u32));
    __array(values, int());
} ls_lan_ingress_tails SEC(".maps") = {
    .values =
        {
            [TC_LAN_INGRESS_V4_SLOT] = (void *)&tc_route4_lan_ingress,
            [TC_LAN_INGRESS_V6_SLOT] = (void *)&tc_route6_lan_ingress,
        },
};

SEC("tc/ingress")
int tc_lan_ingress_route(struct __sk_buff *skb) {
    bool is_ipv4;
    int ret;

    int handoff_ret = xdp_handoff_check(skb, true);
    if (handoff_ret != TC_ACT_OK) return handoff_ret;

    if (likely(current_l3_offset > 0)) {
        ret = is_broadcast_mac(skb);
        if (unlikely(ret != TC_ACT_OK)) {
            return ret;
        }
    }

    ret = current_pkg_type(skb, current_l3_offset, &is_ipv4);
    if (unlikely(ret != TC_ACT_OK)) {
        return TC_ACT_OK;
    }

    if (is_ipv4) {
        bpf_tail_call_static(skb, &ls_lan_ingress_tails, TC_LAN_INGRESS_V4_SLOT);
        ld_from_lan_log("bpf_tail_call_static error");
    } else {
        bpf_tail_call_static(skb, &ls_lan_ingress_tails, TC_LAN_INGRESS_V6_SLOT);
        ld_from_lan_log("bpf_tail_call_static error");
    }

    return TC_ACT_SHOT;
}
