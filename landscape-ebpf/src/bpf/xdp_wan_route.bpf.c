#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"
#include "base/dummy.h"

#include "chain/xdp_meta.h"
#include "chain/vlan_encap.h"
#include "chain/redirect_able.h"
#include "chain/xdp_wan_maps.h"
#include "chain/xdp_lan_maps.h"

#include "route/flow4_maps.h"
#include "route/flow6_maps.h"
#include "route/route4_cache.h"
#include "route/route4_context.h"
#include "route/route4_lan.h"
#include "route/route4_slot.h"
#include "route/route6_cache.h"
#include "route/route6_context.h"
#include "route/route6_lan.h"
#include "route/route6_slot.h"
#include "route/xdp_route_read.h"
#include "route/xdp_wan_route_l4.h"

#include "route/flow_match.h"
#include "neigh/neigh_ip4.h"
#include "neigh/neigh_ip6.h"

char LICENSE[] SEC("license") = "GPL";

// Send directly to a native member, or give TC the resolved exit and tag.
// Static reverse pins still need the original untagged L4 offsets below.
static __always_inline int xdp_lan_exit(struct xdp_md *ctx, u32 svi, u16 vid, u32 mark,
                                        const struct vmac_value *value) {
    if (!vid || !value->member_ifindex) return xdp_redirect_or_tc_handoff(ctx, svi, mark, 0);
    if ((!value->tagged || get_cache_mask(mark) != INGRESS_STATIC_MARK) &&
        xdp_redirect_target_able(value->member_ifindex)) {
        if (value->tagged) {
            struct vlan_egress_cfg tag = {
                .layers = 1,
                .outer_tpid = bpf_htons(ETH_P_8021Q),
                .outer_tci = bpf_htons(vid),
            };
            if (xdp_vlan_encap(ctx, &tag)) return XDP_DROP;
        }
        return bpf_redirect(value->member_ifindex, 0);
    }
    struct xdp_handoff_meta ho = {
        .magic = XDP_HANDOFF_TC_REDIRECT_MAGIC,
        .payload.tc_redirect = {.mark = mark,
                                .target_ifindex = value->member_ifindex,
                                .lan_vid = value->tagged ? vid : 0},
    };
    return xdp_set_handoff_meta(ctx, &ho) ? XDP_DROP : XDP_PASS;
}

// ── lan_redirect_check_in_wan: lan_map lookup with MAC resolution via cache or FIB ──

// Keep the FIB scratch space off the stack of the reverse-cache writer.
static __noinline int resolve_v4_neighbour(struct xdp_md *ctx, struct route4_context *context,
                                           struct route4_lan_info *lan_info,
                                           struct vmac4_key *hop_key, u32 mark) {
    // fib_lookup to fill MAC when neighbor cache missed
    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.tot_len = sizeof(struct iphdr);
    fib.ipv4_src = context->saddr;
    fib.ipv4_dst = hop_key->addr;
    fib.ifindex = lan_info->ifindex;

    int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
    if (rc == BPF_FIB_LKUP_RET_SUCCESS && fib.ifindex == lan_info->ifindex) {
        if (fib.ifindex == ctx->ingress_ifindex) return XDP_PASS;

        struct vmac_value new_val = {.member_ifindex = lan_info->vid ? 0 : lan_info->ifindex,
                                     .proto = ETH_IPV4};
        __builtin_memcpy(new_val.mac, fib.dmac, 6);
        __builtin_memcpy(new_val.dev_mac, lan_info->mac_addr, 6);
        bpf_map_update_elem(&ip4_vmac, hop_key, &new_val, BPF_NOEXIST);

        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, fib.dmac, 6);
        __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, mark, 0);
    }

    // Neighbor cache and FIB both missed: hand off to TC bpf_redirect_neigh
    // so the kernel resolves ARP and rewrites L2 headers instead of emitting a
    // frame carrying the ingress WAN MAC on the LAN interface.
    u32 nh_addr[4] = {hop_key->addr, 0, 0, 0};
    if (xdp_set_tc_redirect_neigh_meta(ctx, lan_info->ifindex, nh_addr) != 0) return XDP_DROP;
    return XDP_PASS;
}

static __always_inline int xdp_route4_lan_redirect_check_in_wan(struct xdp_md *ctx,
                                                                struct route4_context *context,
                                                                struct xdp_pipe_meta *meta) {
    struct route4_lan_key lan_key = {.prefixlen = 32, .addr = context->daddr};
    struct vmac_value *mac_val;

    // ① lan_map lookup (existing user-configured routes)
    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &lan_key);
    if (lan_info == NULL) {
        return XDP_ABORTED;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        return XDP_PASS;
    }

    if (lan_info->ifindex == ctx->ingress_ifindex) {
        return XDP_PASS;
    }
    if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == context->daddr) {
        return XDP_PASS;
    }

    if (!lan_info->has_mac) {
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
    }

    struct vmac4_key hop_key = {
        .ifindex = lan_info->ifindex,
        .addr = lan_info->route_type == ROUTE_TYPE_NEXTHOP ? lan_info->addr : context->daddr,
    };
    mac_val = bpf_map_lookup_elem(&ip4_vmac, &hop_key);
    if (mac_val) {
        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, mac_val->mac, 6);
        __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
        return xdp_lan_exit(ctx, lan_info->ifindex, lan_info->vid, meta->mark, mac_val);
    }

    return resolve_v4_neighbour(ctx, context, lan_info, &hop_key, meta->mark);
}

// Keep the FIB scratch space off the stack of the reverse-cache writer.
static __noinline int resolve_v6_neighbour(struct xdp_md *ctx, struct route6_context *context,
                                           struct route6_lan_info *lan_info,
                                           struct vmac6_key *hop_key, u32 mark) {
    // fib_lookup to fill MAC when neighbor cache missed
    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET6;
    fib.tot_len = sizeof(struct ipv6hdr);
    COPY_ADDR_FROM(fib.ipv6_src, context->saddr.in6_u.u6_addr32);
    COPY_ADDR_FROM(fib.ipv6_dst, hop_key->addr.in6_u.u6_addr32);
    fib.ifindex = lan_info->ifindex;

    int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_OUTPUT);
    if (rc == BPF_FIB_LKUP_RET_SUCCESS && fib.ifindex == lan_info->ifindex) {
        if (fib.ifindex == ctx->ingress_ifindex) return XDP_PASS;

        struct vmac_value new_val = {.member_ifindex = lan_info->vid ? 0 : lan_info->ifindex,
                                     .proto = ETH_IPV6};
        __builtin_memcpy(new_val.mac, fib.dmac, 6);
        __builtin_memcpy(new_val.dev_mac, lan_info->mac_addr, 6);
        bpf_map_update_elem(&ip6_vmac, hop_key, &new_val, BPF_NOEXIST);

        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, fib.dmac, 6);
        __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, mark, 0);
    }

    // Neighbor cache and FIB both missed: hand off to TC bpf_redirect_neigh
    // so the kernel resolves NDP and rewrites L2 headers instead of emitting a
    // frame carrying the ingress WAN MAC on the LAN interface.
    if (xdp_set_tc_redirect_neigh_meta(ctx, lan_info->ifindex, hop_key->addr.in6_u.u6_addr32) != 0)
        return XDP_DROP;
    return XDP_PASS;
}

static __always_inline int xdp_route6_lan_redirect_check_in_wan(struct xdp_md *ctx,
                                                                struct route6_context *context,
                                                                struct xdp_pipe_meta *meta) {
    struct route6_lan_key lan_key = {.prefixlen = 128};
    struct vmac_value *mac_val;
    COPY_ADDR_FROM(lan_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    // ① lan_map lookup
    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &lan_key);
    if (lan_info == NULL) {
        return XDP_ABORTED;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        return XDP_PASS;
    }

    if (lan_info->ifindex == ctx->ingress_ifindex) {
        return XDP_PASS;
    }
    if (lan_info->route_type == ROUTE_TYPE_LAN &&
        ip_addr_equal_in6(&lan_info->addr, &context->daddr)) {
        return XDP_PASS;
    }

    if (!lan_info->has_mac) {
        return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, meta->mark, 0);
    }

    struct vmac6_key hop_key = {.ifindex = lan_info->ifindex};
    COPY_ADDR_FROM(hop_key.addr.in6_u.u6_addr32, lan_info->route_type == ROUTE_TYPE_NEXTHOP
                                                     ? lan_info->addr.in6_u.u6_addr32
                                                     : context->daddr.in6_u.u6_addr32);
    mac_val = bpf_map_lookup_elem(&ip6_vmac, &hop_key);
    if (mac_val) {
        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return XDP_PASS;
        __builtin_memcpy(eth->h_dest, mac_val->mac, 6);
        __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
        return xdp_lan_exit(ctx, lan_info->ifindex, lan_info->vid, meta->mark, mac_val);
    }

    return resolve_v6_neighbour(ctx, context, lan_info, &hop_key, meta->mark);
}

// ── main XDP wan_route ingress ──

static __noinline int
xdp_route4_set_cache_in_wan(struct xdp_md *ctx, struct route4_context *context, u32 link_chain_id) {
    xdp_wan_fill_l4_v4(ctx, context);
    if (unlikely(context->l4_protocol == 0U)) return 0;
    rt4_write_entry(context->daddr, context->saddr, context->dport, context->sport,
                    context->l4_protocol, true, true, 0, ctx->ingress_ifindex, 1U, 0U,
                    (u16)link_chain_id, true, 0U);
    return 0;
}

static __noinline int
xdp_route6_set_cache_in_wan(struct xdp_md *ctx, struct route6_context *context, u32 link_chain_id) {
    xdp_wan_fill_l4_v6(ctx, context);
    if (unlikely(context->l4_protocol == 0U)) return 0;
    rt6_write_entry(&context->daddr, &context->saddr, context->dport, context->sport,
                    context->l4_protocol, true, true, 0, ctx->ingress_ifindex, 1U, 0U,
                    (u16)link_chain_id, true, 0U);
    return 0;
}

SEC("xdp")
int xdp_wan_route_ingress(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    int ret;

    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (unlikely(is_broadcast_or_mcast_mac(eth->h_dest))) return XDP_PASS;

    if (eth->h_proto == ETH_IPV4) {
        struct route4_context context = {};
        struct xdp_pipe_meta meta = {};
        ret = xdp_read_ipv4(ctx, &context);
        if (ret) return ret;
        if (unlikely(is_broadcast_ip4(context.daddr))) {
            return XDP_PASS;
        }
        xdp_get_meta(ctx, &meta);

        ret = xdp_route4_lan_redirect_check_in_wan(ctx, &context, &meta);
        if (ret == XDP_REDIRECT || (ret == XDP_PASS && xdp_has_tc_redirect_meta(ctx))) {
            if (unlikely(get_cache_mask(meta.mark) == INGRESS_STATIC_MARK)) {
                (void)xdp_route4_set_cache_in_wan(ctx, &context, meta.target_chain_id);
            }
        }
        return ret;
    } else if (eth->h_proto == ETH_IPV6) {
        struct route6_context context = {};
        struct xdp_pipe_meta meta = {};
        ret = xdp_read_ipv6(ctx, &context);
        if (ret) return ret;
        if (unlikely(is_broadcast_ip6(context.daddr.in6_u.u6_addr8))) {
            return XDP_PASS;
        }
        xdp_get_meta(ctx, &meta);
        ret = xdp_route6_lan_redirect_check_in_wan(ctx, &context, &meta);
        if (ret == XDP_REDIRECT || (ret == XDP_PASS && xdp_has_tc_redirect_meta(ctx))) {
            if (unlikely(get_cache_mask(meta.mark) == INGRESS_STATIC_MARK)) {
                (void)xdp_route6_set_cache_in_wan(ctx, &context, meta.target_chain_id);
            }
        }
        return ret;
    }

    return XDP_PASS;
}
