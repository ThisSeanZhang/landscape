#ifndef __LD_ROUTE4_SLOT_H__
#define __LD_ROUTE4_SLOT_H__
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "route/route4_context.h"
#include "route/route_common.h"

struct route4_target_info {
    u32 ifindex;
    u8 has_mac;
    u8 target_kind;
    __u16 link_chain_id;
};

_Static_assert(sizeof(struct route4_target_info) == 8, "route4_target_info must be 8 bytes");

struct route4_target_selector {
    u32 n;
    u32 _pad;
    u32 cut[ROUTE_MAX_TARGETS];
    struct route4_target_info target[ROUTE_MAX_TARGETS];
};

_Static_assert(sizeof(struct route4_target_selector) == 200,
               "route4_target_selector must be 200 bytes");

/* First u64: bit0 type, bits 1.. version. zone = (version & 1), so the active
 * zone is (header >> 1) & 1. The writer fills the inactive zone and then
 * release-publishes a new header; 5ms grace protects the retired zone from
 * being reused while a reader may still be inside it. */
struct route4_target_bank {
    u64 header;
    struct route4_target_selector zone[2];
};

_Static_assert(sizeof(struct route4_target_bank) == 408, "route4_target_bank must be 408 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct route4_target_bank);
    __uint(max_entries, 256);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rt4_flow_target_map SEC(".maps");

static __always_inline bool route4_pick_target(u32 flow_id, const struct route4_context *ctx,
                                               struct route4_target_info *out, bool *cache_l2_out) {
    struct route4_target_bank *bank = bpf_map_lookup_elem(&rt4_flow_target_map, &flow_id);
    if (unlikely(!bank)) return false;

    u64 header = *(volatile u64 *)&bank->header;
    bool five_tuple_mode = (header & 1ULL) == ROUTE_TARGET_TYPE_FIVE_TUPLE;
    if (unlikely(five_tuple_mode && (ctx->frag_flags & ROUTE_FRAG_MISS))) return false;

    bool use_l2 = five_tuple_mode && (ctx->l4_protocol != 0U);
    if (cache_l2_out) *cache_l2_out = use_l2;

    u32 zone = (u32)((header >> 1) & 1);
    const struct route4_target_selector *s = &bank->zone[zone];

    u32 n = s->n;
    if (unlikely(n == 0)) return false;
    if (n > ROUTE_MAX_TARGETS) n = ROUTE_MAX_TARGETS;
    if (n == 1) {
        *out = s->target[0];
        return true;
    }

    u32 h;
    if (use_l2) {
        u32 ports = ((u32)ctx->sport) | (((u32)ctx->dport) << 16);
        h = route_hash_mix32((u32)ctx->saddr ^ 0x9e3779b9U);
        h = route_hash_mix32(h ^ (u32)ctx->daddr);
        h = route_hash_mix32(h ^ ports);
        h = route_hash_mix32(h ^ (u32)ctx->l4_protocol);
    } else {
        h = route_hash_mix32((u32)ctx->daddr);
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

#endif /* __LD_ROUTE4_SLOT_H__ */
