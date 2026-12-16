#include <vmlinux.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "base/landscape.h"
#include "chain/tc_cb.h"
#include "route/tc_route_l4.h"
#include "route/route4_path.h"
#include "route/route6_path.h"

char LICENSE[] SEC("license") = "GPL";

const volatile u32 current_l3_offset = 14;

static __always_inline int read_route6_context(struct __sk_buff *skb,
                                               struct route6_context *context) {
    struct route_view view = {.l3_offset = current_l3_offset, .l3_protocol = LANDSCAPE_IPV6_TYPE};
    return route6_read_context_from_scan(skb, &view, context);
}

static __always_inline int read_route4_context(struct __sk_buff *skb,
                                               struct route4_context *context) {
    struct route_view view = {.l3_offset = current_l3_offset, .l3_protocol = LANDSCAPE_IPV4_TYPE};
    return route4_read_context_from_scan(skb, &view, context);
}

SEC("tc")
int test_route_v6_search_cache_in_lan(struct __sk_buff *skb) {
    struct route6_context context = {0};
    u32 flow_mark = skb->mark;
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return route6_search_cache_in_lan(skb, current_l3_offset, &context, &flow_mark);
}

SEC("tc")
int test_route_v6_set_cache_in_wan(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return route6_set_cache_in_wan(&context, current_l3_offset, skb->ifindex, tc_cb_chain(skb));
}

SEC("tc")
int test_route6_pick_wan_by_flow_id_default(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route6_target_info target_info = {0};
    if (!route6_pick_target(0, &context, &target_info, NULL)) {
        return TC_ACT_UNSPEC;
    }
    return (int)target_info.ifindex;
}

SEC("tc")
int test_route6_pick_wan_by_flow_id_non_default(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route6_target_info target_info = {0};
    if (!route6_pick_target(5, &context, &target_info, NULL)) {
        return TC_ACT_SHOT;
    }
    return (int)target_info.ifindex;
}

SEC("tc")
int test_route6_cached_docker_vlan_id(struct __sk_buff *skb) {
    struct route6_cache_value target = {0};
    target.mark_value = 0x0305;

    return route_flow_mark_vlan_id(target.mark_value);
}

SEC("tc")
int test_route6_cached_docker_redirect(struct __sk_buff *skb) {
    struct route6_cache_value target = {0};
    target.mark_value = 0x0305;

    int ret = bpf_skb_vlan_push(skb, ETH_P_8021Q, route_flow_mark_vlan_id(target.mark_value));
    if (ret) {
        return ret;
    }

    return skb->vlan_tci;
}

// ── lan_redirect_check unit hooks: each wraps one of the three per-hook
//    lan_redirect_check implementations so tests can lock their behaviour
//    before any dedup refactor. ──

SEC("tc")
int test_route4_lan_redirect_check_in_wan(struct __sk_buff *skb) {
    struct route4_context context = {0};
    int ret = read_route4_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return tc_route4_lan_redirect_check_in_wan(skb, current_l3_offset, &context);
}

SEC("tc")
int test_route4_lan_redirect_check_in_lan(struct __sk_buff *skb) {
    struct route4_context context = {0};
    int ret = read_route4_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return tc_route4_lan_redirect_check_in_lan(skb, current_l3_offset, &context,
                                               skb->ingress_ifindex);
}

SEC("tc")
int test_route4_lan_redirect_check_in_wan_egress(struct __sk_buff *skb) {
    struct route4_context context = {0};
    int ret = read_route4_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return tc_route4_lan_redirect_check_in_wan_egress(skb, current_l3_offset, &context);
}
SEC("tc")
int test_route6_lan_redirect_check_in_wan(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return tc_route6_lan_redirect_check_in_wan(skb, current_l3_offset, &context);
}

SEC("tc")
int test_route6_lan_redirect_check_in_lan(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return tc_route6_lan_redirect_check_in_lan(skb, current_l3_offset, &context,
                                               skb->ingress_ifindex);
}

SEC("tc")
int test_route6_lan_redirect_check_in_wan_egress(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    return tc_route6_lan_redirect_check_in_wan_egress(skb, current_l3_offset, &context);
}

SEC("tc")
int test_route4_set_cache_in_lan(struct __sk_buff *skb) {
    struct route4_context context = {0};
    int ret = read_route4_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route4_target_info picked = {0};
    bool use_l2 = false;
    if (!route4_pick_target(get_flow_id(skb->mark), &context, &picked, &use_l2)) {
        return TC_ACT_OK;
    }
    route4_frag_cache_store_first(&context);
    return route4_set_cache_in_lan(&context, skb->mark, 0, &picked, use_l2);
}

SEC("tc")
int test_route6_set_cache_in_lan(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route6_target_info picked = {0};
    bool use_l2 = false;
    if (!route6_pick_target(get_flow_id(skb->mark), &context, &picked, &use_l2)) {
        return TC_ACT_OK;
    }
    route6_frag_cache_store_first_tc(skb, current_l3_offset, &context);
    return route6_set_cache_in_lan(&context, skb->mark, 0, &picked, use_l2);
}

SEC("tc")
int test_route4_set_cache_in_lan_checked(struct __sk_buff *skb) {
    struct route4_context context = {0};
    int ret = read_route4_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route4_target_info picked = {0};
    bool use_l2 = false;
    if (!route4_pick_target(get_flow_id(skb->mark), &context, &picked, &use_l2)) {
        return TC_ACT_OK;
    }
    struct rt_cache_lan_epoch epoch = {.lan_gen = skb->cb[0], .rule_seq = skb->cb[1]};
    u8 qos = (u8)(skb->priority & 0xF);
    return route4_set_cache_in_lan_checked(&context, skb->mark, qos, &picked, use_l2, epoch);
}

SEC("tc")
int test_route6_set_cache_in_lan_checked(struct __sk_buff *skb) {
    struct route6_context context = {0};
    int ret = read_route6_context(skb, &context);
    if (ret != TC_ACT_OK) {
        return ret;
    }

    struct route6_target_info picked = {0};
    bool use_l2 = false;
    if (!route6_pick_target(get_flow_id(skb->mark), &context, &picked, &use_l2)) {
        return TC_ACT_OK;
    }
    struct rt_cache_lan_epoch epoch = {.lan_gen = skb->cb[0], .rule_seq = skb->cb[1]};
    u8 qos = (u8)(skb->priority & 0xF);
    return route6_set_cache_in_lan_checked(&context, skb->mark, qos, &picked, use_l2, epoch);
}

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} test_xdp_tail_progs SEC(".maps");

SEC("xdp")
int test_xdp_exhaust_headroom_and_tailcall(struct xdp_md *ctx) {
    /* Linux BPF_PROG_TEST_RUN gives XDP_PACKET_HEADROOM (256 B), of which
     * sizeof(struct xdp_frame) (40 B on x86_64) is reserved at the start.
     * Move ctx->data left by 200 bytes so only 16 bytes of headroom remain
     * (< sizeof(struct xdp_handoff_meta) == 24), relocate the 96-byte test
     * frame back to ctx->data, trim the trailing 200 bytes, and tail-call
     * the real unmodified xdp_lan_route so bpf_xdp_adjust_meta(ctx, -24)
     * deterministically fails in-kernel. */
    if (bpf_xdp_adjust_head(ctx, -200) != 0) {
        return XDP_ABORTED;
    }
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 200 + 96 > data_end) {
        return XDP_ABORTED;
    }
    __builtin_memcpy(data, data + 200, 96);
    if (bpf_xdp_adjust_tail(ctx, -200) != 0) {
        return XDP_ABORTED;
    }
    bpf_tail_call(ctx, &test_xdp_tail_progs, 0);
    return XDP_ABORTED;
}
