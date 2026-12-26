#ifndef __LD_ROUTE6_SLOT_H__
#define __LD_ROUTE6_SLOT_H__
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "route/route6_context.h"
#include "route/route_common.h"

struct route6_target_info {
    u32 ifindex;
    u8 has_mac;
    u8 target_kind;
    __u16 link_chain_id;
};

_Static_assert(sizeof(struct route6_target_info) == 8, "route6_target_info must be 8 bytes");

struct route6_target_selector {
    u32 n;
    u32 _pad;
    u32 cut[ROUTE_MAX_TARGETS];
    struct route6_target_info target[ROUTE_MAX_TARGETS];
};

_Static_assert(sizeof(struct route6_target_selector) == 200,
               "route6_target_selector must be 200 bytes");

/* See route4_slot.h: header = (version << 1) | type, zone = (header >> 1) & 1. */
struct route6_target_bank {
    u64 header;
    struct route6_target_selector zone[2];
};

_Static_assert(sizeof(struct route6_target_bank) == 408, "route6_target_bank must be 408 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct route6_target_bank);
    __uint(max_entries, 256);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rt6_flow_target_map SEC(".maps");

static __always_inline bool route6_pick_target(u32 flow_id, const struct route6_context *ctx,
                                               struct route6_target_info *out, bool *cache_l2_out) {
    struct route6_target_bank *bank = bpf_map_lookup_elem(&rt6_flow_target_map, &flow_id);
    if (unlikely(!bank)) return false;

    u64 header = *(volatile u64 *)&bank->header;
    bool five_tuple_mode = (header & 1ULL) == ROUTE_TARGET_TYPE_FIVE_TUPLE;
    if (unlikely(five_tuple_mode && (ctx->frag_flags & ROUTE_FRAG_MISS))) return false;

    bool use_l2 = five_tuple_mode && (ctx->l4_protocol != 0U);
    if (cache_l2_out) *cache_l2_out = use_l2;

    u32 zone = (u32)((header >> 1) & 1);
    const struct route6_target_selector *s = &bank->zone[zone];

    u32 n = s->n;
    if (unlikely(n == 0)) return false;
    if (n > ROUTE_MAX_TARGETS) n = ROUTE_MAX_TARGETS;
    if (n == 1) {
        *out = s->target[0];
        return true;
    }

    u32 h = 0;
    if (use_l2) {
        u32 ports = ((u32)ctx->sport) | (((u32)ctx->dport) << 16);
#pragma unroll
        for (int i = 0; i < 4; i++) h = route_hash_mix32(h ^ (u32)ctx->saddr.in6_u.u6_addr32[i]);
#pragma unroll
        for (int i = 0; i < 4; i++) h = route_hash_mix32(h ^ (u32)ctx->daddr.in6_u.u6_addr32[i]);
        h = route_hash_mix32(h ^ ports);
        h = route_hash_mix32(h ^ (u32)ctx->l4_protocol);
    } else {
#pragma unroll
        for (int i = 0; i < 4; i++) h = route_hash_mix32(h ^ (u32)ctx->daddr.in6_u.u6_addr32[i]);
    }

    u32 lo = 0, hi = n - 1;
#pragma unroll
    for (int k = 0; k < 4; k++) {
        if (lo < hi) {
            u64 mid = lo + ((hi - lo) >> 1);
            barrier_var(mid);
            mid &= (ROUTE_MAX_TARGETS - 1);
            if (h < s->cut[mid])
                hi = (u32)mid;
            else
                lo = (u32)mid + 1;
        }
    }
    u64 idx = lo;
    barrier_var(idx);
    idx &= (ROUTE_MAX_TARGETS - 1);
    *out = s->target[idx];
    return true;
}

#endif /* __LD_ROUTE6_SLOT_H__ */
