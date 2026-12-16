#ifndef __LD_NEIGH_LEARN_H__
#define __LD_NEIGH_LEARN_H__

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "base/landscape.h"
#include "chain/tc_cb.h"
#include "neigh/neigh_ip4.h"
#include "neigh/neigh_ip6.h"
#include "route/route4_context.h"
#include "route/route6_context.h"

static __always_inline void learn_src_ip4_vmac_xdp(struct xdp_md *ctx,
                                                   const struct route4_context *context) {
    struct vmac4_key src_key = {.addr = context->saddr, .ifindex = ctx->ingress_ifindex};
    if (bpf_map_lookup_elem(&ip4_vmac, &src_key) != NULL) return;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return;

    struct vmac_value new_val = {
        .member_ifindex = ctx->ingress_ifindex,
        .proto = ETH_IPV4,
    };
    __builtin_memcpy(new_val.mac, eth->h_source, 6);
    bpf_map_update_elem(&ip4_vmac, &src_key, &new_val, BPF_NOEXIST);
}

static __always_inline void learn_src_ip6_vmac_xdp(struct xdp_md *ctx,
                                                   const struct route6_context *context) {
    struct vmac6_key src_key = {.ifindex = ctx->ingress_ifindex};
    COPY_ADDR_FROM(src_key.addr.in6_u.u6_addr8, context->saddr.in6_u.u6_addr8);
    if (bpf_map_lookup_elem(&ip6_vmac, &src_key) != NULL) return;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return;

    struct vmac_value new_val = {
        .member_ifindex = ctx->ingress_ifindex,
        .proto = ETH_IPV6,
    };
    __builtin_memcpy(new_val.mac, eth->h_source, 6);
    bpf_map_update_elem(&ip6_vmac, &src_key, &new_val, BPF_NOEXIST);
}

// A lease or DAD can arrive before traffic. Promote a matching binding to
// a direct exit, and follow a host moving between member ports.
static __always_inline void learn_member(struct __sk_buff *skb, void *map, const void *key,
                                         __be16 proto) {
    struct vmac_value *old = bpf_map_lookup_elem(map, key);
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth))) return;
    if (is_zero_mac(eth.h_source) || (eth.h_source[0] & 1)) return;
    u32 member = skb->ifindex;
    u8 tagged = !!(skb->cb[3] & TC_LAN_TAGGED_MEMBER);
    u32 now = bpf_ktime_get_ns() / 1000000000ULL + 1;
    u8 source = LD_MAC_SOURCE_TC;
    u32 binding_sec = now;
    if (old) {
        bool same = !__builtin_memcmp(old->mac, eth.h_source, 6);
        if (!same && old->sourced != LD_MAC_SOURCE_TC) return;
        if (same && old->member_ifindex == member && old->tagged == tagged &&
            (!old->member_sec || now - old->member_sec < 15))
            return;
        // Learning a port must not shorten a service or DAD binding's lifetime.
        if (old->sourced != LD_MAC_SOURCE_TC) {
            source = old->sourced;
            binding_sec = old->binding_sec;
        }
    }
    struct vmac_value value = {
        .member_ifindex = member,
        .tagged = tagged,
        .proto = proto,
        .sourced = source,
        .binding_sec = binding_sec,
        .member_sec = now,
    };
    __builtin_memcpy(value.mac, eth.h_source, 6);
    __builtin_memcpy(value.dev_mac, eth.h_dest, 6);
    bpf_map_update_elem(map, key, &value, old ? BPF_EXIST : BPF_NOEXIST);
}

static __always_inline void learn_src_ip4_vmac_tc(struct __sk_buff *skb,
                                                  const struct route4_context *context,
                                                  u32 current_l3_offset, u32 svi) {
    if (!current_l3_offset || !svi || !context->saddr) return;
    struct vmac4_key key = {.addr = context->saddr, .ifindex = svi};
    learn_member(skb, &ip4_vmac, &key, ETH_IPV4);
}

static __always_inline void learn_src_ip6_vmac_tc(struct __sk_buff *skb,
                                                  const struct route6_context *context,
                                                  u32 current_l3_offset, u32 svi) {
    if (!current_l3_offset || !svi || ip_addr_is_zero_in6(&context->saddr)) return;
    struct vmac6_key key = {.addr = context->saddr, .ifindex = svi};
    learn_member(skb, &ip6_vmac, &key, ETH_IPV6);
}
#endif
