#ifndef __LD_NEIGH_LEARN_H__
#define __LD_NEIGH_LEARN_H__

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "base/landscape.h"
#include "neigh/neigh_ip4.h"
#include "neigh/neigh_ip6.h"
#include "route/route4_context.h"
#include "route/route6_context.h"

static __always_inline void learn_src_ip_mac_v4_xdp(struct xdp_md *ctx,
                                                    const struct route4_context *context) {
    struct mac_key_v4 src_key = {.addr = context->saddr};
    if (bpf_map_lookup_elem(&ip_mac_v4, &src_key) != NULL) return;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return;

    struct mac_value_v4 new_val = {
        .ifindex = ctx->ingress_ifindex,
        .proto = ETH_IPV4,
    };
    __builtin_memcpy(new_val.mac, eth->h_source, 6);
    bpf_map_update_elem(&ip_mac_v4, &src_key, &new_val, BPF_NOEXIST);
}

static __always_inline void learn_src_ip_mac_v6_xdp(struct xdp_md *ctx,
                                                    const struct route6_context *context) {
    struct mac_key_v6 src_key = {};
    COPY_ADDR_FROM(src_key.addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8);
    if (bpf_map_lookup_elem(&ip_mac_v6, &src_key) != NULL) return;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return;

    struct mac_value_v6 new_val = {
        .ifindex = ctx->ingress_ifindex,
        .proto = ETH_IPV6,
    };
    __builtin_memcpy(new_val.mac, eth->h_source, 6);
    bpf_map_update_elem(&ip_mac_v6, &src_key, &new_val, BPF_NOEXIST);
}

static __always_inline void learn_src_ip_mac_v4_tc(struct __sk_buff *skb,
                                                   const struct route4_context *context,
                                                   u32 current_l3_offset, u32 lan_ifindex) {
    if (unlikely(current_l3_offset == 0)) return;

    struct mac_key_v4 src_key = {.addr = context->saddr};
    if (bpf_map_lookup_elem(&ip_mac_v4, &src_key) != NULL) return;

    // Keep the SVI identity used by kernel neighbours and same-LAN replies.
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth))) return;

    struct mac_value_v4 new_val = {
        .ifindex = lan_ifindex,
        .proto = ETH_IPV4,
    };
    __builtin_memcpy(new_val.mac, eth.h_source, 6);
    __builtin_memcpy(new_val.dev_mac, eth.h_dest, 6);
    bpf_map_update_elem(&ip_mac_v4, &src_key, &new_val, BPF_NOEXIST);
}

static __always_inline void learn_src_ip_mac_v6_tc(struct __sk_buff *skb,
                                                   const struct route6_context *context,
                                                   u32 current_l3_offset, u32 lan_ifindex) {
    if (unlikely(current_l3_offset == 0)) return;

    struct mac_key_v6 src_key = {};
    COPY_ADDR_FROM(src_key.addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8);
    if (bpf_map_lookup_elem(&ip_mac_v6, &src_key) != NULL) return;

    // Keep the SVI identity used by kernel neighbours and same-LAN replies.
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth))) return;

    struct mac_value_v6 new_val = {
        .ifindex = lan_ifindex,
        .proto = ETH_IPV6,
    };
    __builtin_memcpy(new_val.mac, eth.h_source, 6);
    __builtin_memcpy(new_val.dev_mac, eth.h_dest, 6);
    bpf_map_update_elem(&ip_mac_v6, &src_key, &new_val, BPF_NOEXIST);
}

#endif /* __LD_NEIGH_LEARN_H__ */
