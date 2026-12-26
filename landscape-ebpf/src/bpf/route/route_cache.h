#ifndef __LD_ROUTE_CACHE_H__
#define __LD_ROUTE_CACHE_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "map/arena.h"

#define RT_CACHE_SLOTS 65536U
#define RT_CACHE_WAYS 8U
#define RT_CACHE_BUCKETS (RT_CACHE_SLOTS / RT_CACHE_WAYS) /* 8192 */
#define RT_CACHE_TABLES 4U                                /* 0=v4 L1, 1=v4 L2, 2=v6 L1, 3=v6 L2 */

#define RT_CACHE_TBL_V4_L1 0U
#define RT_CACHE_TBL_V4_L2 1U
#define RT_CACHE_TBL_V6_L1 2U
#define RT_CACHE_TBL_V6_L2 3U

#define RT_CACHE_OFF_V4_L1 0U
#define RT_CACHE_OFF_V4_L2 (RT_CACHE_SLOTS * 32U)
#define RT_CACHE_OFF_V6_L1 (RT_CACHE_OFF_V4_L2 + RT_CACHE_SLOTS * 32U)
#define RT_CACHE_OFF_V6_L2 (RT_CACHE_OFF_V6_L1 + RT_CACHE_SLOTS * 64U)
#define RT_CACHE_ARENA_BYTES (RT_CACHE_OFF_V6_L2 + RT_CACHE_SLOTS * 64U) /* 12 MiB */
#define RT_CACHE_ARENA_PAGES (RT_CACHE_ARENA_BYTES / 4096U)              /* 3072 pages */

#define RT_SLOT_FLAG_PINNED 0x01U
#define RT_SLOT_FLAG_HAS_MAC 0x02U
#define RT_SLOT_FLAG_TARGET_KIND_LOW 0x04U
#define RT_SLOT_FLAG_XDP_REDIRECT 0x08U
#define RT_SLOT_FLAG_TARGET_KIND_HIGH 0x80U

static __always_inline u8 rt_slot_target_kind_from_flags(u8 flags) {
    return (u8)(((flags & RT_SLOT_FLAG_TARGET_KIND_LOW) ? 1U : 0U) |
                ((flags & RT_SLOT_FLAG_TARGET_KIND_HIGH) ? 2U : 0U));
}

static __always_inline u8 rt_slot_target_kind_flags(u8 kind) {
    u8 flags = 0U;
    if (kind & 1U) flags |= RT_SLOT_FLAG_TARGET_KIND_LOW;
    if (kind & 2U) flags |= RT_SLOT_FLAG_TARGET_KIND_HIGH;
    return flags;
}

/* Unpromoted 1-packet LAN flows carry +4096 ticks (~16s @ HZ=250) virtual idle
 * age so single-packet scan floods are evicted before hot multi-packet LAN
 * connections, while brand-new SYNs still beat long-idle historical slots. */
#define RT_CACHE_PROB_IDLE_BIAS 4096U

struct rt_cache_slot_v4 {
    __be32 local_addr;
    __be32 remote_addr;
    __be16 local_port;
    __be16 remote_port;
    u8 proto;
    u8 flags;
    __u16 link_chain_id;
    __u32 mark_value;
    __u32 ifindex;
    __u32 gen;
    __u32 last_seen;
};
_Static_assert(sizeof(struct rt_cache_slot_v4) == 32, "rt_cache_slot_v4 must be 32 bytes");

struct rt_cache_slot_v6 {
    struct in6_addr local_addr;
    struct in6_addr remote_addr;
    __be16 local_port;
    __be16 remote_port;
    u8 proto;
    u8 flags;
    __u16 link_chain_id;
    __u32 mark_value;
    __u32 ifindex;
    __u32 gen;
    __u32 last_seen;
    __u64 _pad;
};
_Static_assert(sizeof(struct rt_cache_slot_v6) == 64, "rt_cache_slot_v6 must be 64 bytes");

struct rt_cache_cfg {
    __u32 lan_gen;
    __u32 wan_gen;
    __u32 lan_ttl;
    __u32 wan_ttl;
    __u32 refresh_ticks;
    __u32 lan_rule_seq;
    __u32 _pad[2];
};
_Static_assert(sizeof(struct rt_cache_cfg) == 32, "rt_cache_cfg must be 32 bytes");

/* 16-byte compact control header per 8-way bucket:
 * - `tags`: 8x 1-byte SWAR signature (0x00 = empty, 0x80|(h>>57) = occupied).
 * - `seq`:  64-bit seqlock & metadata word (64-bit for BPF cmpxchg under -mcpu=v2):
 *           bit 0       = writer lock (odd while writer active)
 *           bits 1..52  = monotonic version (incremented by +2 on unlock)
 *           bits 53..55 = 3-bit clock tie-breaker hand
 *           bits 56..63 = 8-bit `pin_mask` (bit w = 1 iff way w is WAN_PIN)
 */
struct rt_cache_ctrl_bucket {
    __u64 tags;
    __u64 seq;
};
_Static_assert(sizeof(struct rt_cache_ctrl_bucket) == 16, "rt_cache_ctrl_bucket must be 16 bytes");

struct rt_cache_ctrl_state {
    struct rt_cache_cfg cfg;
    struct rt_cache_ctrl_bucket buckets[RT_CACHE_TABLES * RT_CACHE_BUCKETS];
    __u32 l2_cnt_v4[RT_CACHE_BUCKETS];
    __u32 l2_cnt_v6[RT_CACHE_BUCKETS];
    __u8 ref_masks[RT_CACHE_TABLES * RT_CACHE_BUCKETS];
};
_Static_assert(sizeof(struct rt_cache_ctrl_state) == 622624,
               "rt_cache_ctrl_state size must match Rust mirror");

struct {
    __uint(type, BPF_MAP_TYPE_ARENA_V);
    __uint(key_size, 0);
    __uint(value_size, 0);
    __uint(max_entries, RT_CACHE_ARENA_PAGES);
    __uint(map_flags, BPF_F_MMAPABLE);
} rt_cache_arena SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct rt_cache_ctrl_state);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_MMAPABLE);
} rt_cache_ctrl_map SEC(".maps");

struct bpf_arena___rt_cache {
    u64 user_vm_start;
} __attribute__((preserve_access_index));

static __always_inline void __arena *rt_cache_arena_at(u32 byte_off) {
    void __arena *p =
        (void __arena *)(((struct bpf_arena___rt_cache *)&rt_cache_arena)->user_vm_start +
                         (u64)byte_off);
    ARENA_CAST_KERN(p);
    return p;
}

static __always_inline struct rt_cache_ctrl_state *rt_cache_ctrl(void) {
    u32 zero = 0;
    return bpf_map_lookup_elem(&rt_cache_ctrl_map, &zero);
}

static __always_inline u64 rt_cache_mix64(u64 x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    return x ^ (x >> 33);
}

static __always_inline u64 rt_cache_hash_v6_pair(const u64 *a) {
    u64 h0 = rt_cache_mix64(a[0] ^ 0x9e3779b97f4a7c15ULL) ^ rt_cache_mix64(a[1]);
    u64 h1 = rt_cache_mix64(a[2] ^ 0xbf58476d1ce4e5b9ULL) ^ rt_cache_mix64(a[3]);
    return rt_cache_mix64(h0 ^ h1);
}

/* Exact borrow-free 8-way parallel byte equality check in 5 ALU ops. */
static __always_inline u64 rt_cache_swar_match8(u64 tags, u8 want_tag) {
    u64 x = tags ^ ((u64)want_tag * 0x0101010101010101ULL);
    u64 y = (x & 0x7f7f7f7f7f7f7f7fULL) + 0x7f7f7f7f7f7f7f7fULL;
    return ~(y | x | 0x7f7f7f7f7f7f7f7fULL);
}

static __always_inline u32 rt_cache_first_way64(u64 m) {
    u32 n = 0;
    if ((m & 0xffffffffULL) == 0ULL) {
        n += 4U;
        m >>= 32;
    }
    if ((m & 0x0000ffffULL) == 0ULL) {
        n += 2U;
        m >>= 16;
    }
    if ((m & 0x000000ffULL) == 0ULL) {
        n += 1U;
    }
    return n & 7U;
}

static __always_inline u32 rt_cache_ctz8(u32 x) {
    u32 n = 0;
    if ((x & 0x0fU) == 0U) {
        n += 4U;
        x >>= 4;
    }
    if ((x & 0x03U) == 0U) {
        n += 2U;
        x >>= 2;
    }
    if ((x & 0x01U) == 0U) {
        n += 1U;
    }
    return n & 7U;
}

static __always_inline u32 rt_cache_pick_way8(u32 mask8, u32 hand) {
    u32 rot = ((mask8 | (mask8 << 8)) >> (hand & 7U)) & 0xffU;
    return (hand + rt_cache_ctz8(rot)) & 7U;
}

static __always_inline u64 rt_cache_load_u64_acq(const __u64 *p) {
    asm volatile("" ::: "memory");
    u64 v = *(volatile const __u64 *)p;
    asm volatile("" ::: "memory");
    return v;
}

static __always_inline u32 rt_cache_active_gen(const __u32 *raw_gen_ptr) {
    asm volatile("" ::: "memory");
    u32 g = *(volatile const __u32 *)raw_gen_ptr;
    asm volatile("" ::: "memory");
    return g == 0xffffffffU ? 1U : (g + 1U);
}

/* Cold-path epoch snapshot captured BEFORE rule evaluation so concurrent
 * rule/QoS updates (full `lan_gen` bump or selective `lan_rule_seq` bump)
 * prevent stale verdicts from being written back into the new generation. */
struct rt_cache_lan_epoch {
    u32 lan_gen;
    u32 rule_seq;
};

static __always_inline struct rt_cache_lan_epoch rt_cache_snapshot_lan_epoch(void) {
    struct rt_cache_lan_epoch ep = {0, 0};
    struct rt_cache_ctrl_state *st = rt_cache_ctrl();
    if (unlikely(!st)) return ep;
    ep.lan_gen = rt_cache_active_gen(&st->cfg.lan_gen);
    asm volatile("" ::: "memory");
    ep.rule_seq = *(volatile const __u32 *)&st->cfg.lan_rule_seq;
    asm volatile("" ::: "memory");
    return ep;
}

#define RT_SEQ_VER_MASK ((1ULL << 53) - 2ULL)

static __always_inline u64 rt_cache_pack_seq(u64 prev_s, u32 hand, u8 pbits) {
    u64 ver = (prev_s + 2ULL) & RT_SEQ_VER_MASK;
    return ver | (((u64)(hand & 7U)) << 53) | (((u64)pbits) << 56);
}

#endif /* __LD_ROUTE_CACHE_H__ */
