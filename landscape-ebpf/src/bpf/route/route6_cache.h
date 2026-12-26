#ifndef __LD_ROUTE6_CACHE_H__
#define __LD_ROUTE6_CACHE_H__
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "route/route_cache.h"
#include "route/route6_slot.h"
#include "chain/redirect_able.h"

struct route6_cache_key {
    struct in6_addr local_addr;
    struct in6_addr remote_addr;
};

struct route6_cache_value {
    __u32 mark_value;
    u8 has_mac;
    u8 target_kind;
    u8 xdp_redirect_able;
    u8 is_pinned;
    __u32 ifindex;
    __u16 link_chain_id;
    u8 qos;
    u8 _pad_tail[1];
};

_Static_assert(sizeof(struct route6_cache_key) == 32, "route6_cache_key must be 32 bytes");
_Static_assert(sizeof(struct route6_cache_value) == 16, "route6_cache_value must be 16 bytes");
_Static_assert(__builtin_offsetof(struct route6_cache_value, link_chain_id) == 12,
               "route6_cache_value link_chain_id must be at offset 12");

static __always_inline u64 rt6_hash_words(u64 a0, u64 a1, u64 a2, u64 a3) {
    u64 h0 = rt_cache_mix64(a0 ^ 0x9e3779b97f4a7c15ULL) ^ rt_cache_mix64(a1);
    u64 h1 = rt_cache_mix64(a2 ^ 0xbf58476d1ce4e5b9ULL) ^ rt_cache_mix64(a3);
    return rt_cache_mix64(h0 ^ h1);
}

static __always_inline void rt6_pack_pair(const struct in6_addr *local_addr,
                                          const struct in6_addr *remote_addr, u64 out[4]) {
    __builtin_memcpy(&out[0], local_addr->in6_u.u6_addr8, 16);
    __builtin_memcpy(&out[2], remote_addr->in6_u.u6_addr8, 16);
}

static __always_inline bool rt6_slot_addr_eq(const struct rt_cache_slot_v6 __arena *sl,
                                             const u64 a[4]) {
    const u64 __arena *w = (const u64 __arena *)&sl->local_addr;
    return ((*(volatile const u64 __arena *)&w[0] ^ a[0]) |
            (*(volatile const u64 __arena *)&w[1] ^ a[1]) |
            (*(volatile const u64 __arena *)&w[2] ^ a[2]) |
            (*(volatile const u64 __arena *)&w[3] ^ a[3])) == 0ULL;
}

static __always_inline int rt6_probe_bucket(struct rt_cache_ctrl_state *st, u32 tbl_idx, u32 bidx,
                                            u32 bucket_byte_off, u8 want_tag, bool is_l2,
                                            const u64 a[4], u32 ports, u8 proto, u32 now,
                                            u32 lan_gen, u32 wan_gen,
                                            struct route6_cache_value *out) {
    u32 flat_idx = tbl_idx * RT_CACHE_BUCKETS + bidx;
    struct rt_cache_ctrl_bucket *ctrl = &st->buckets[flat_idx];

#pragma unroll
    for (int attempt = 0; attempt < 2; attempt++) {
        u64 s1 = rt_cache_load_u64_acq(&ctrl->seq);
        if (unlikely(s1 & 1ULL)) continue;

        u64 tags = *(volatile const u64 *)&ctrl->tags;
        u64 m = rt_cache_swar_match8(tags, want_tag);
        if (likely(m == 0ULL)) {
            if (likely(rt_cache_load_u64_acq(&ctrl->seq) == s1)) return 1;
            continue;
        }

        u8 pbits = (u8)(s1 >> 56);
        u8 rbits = *(volatile const u8 *)&st->ref_masks[flat_idx];
        u32 lan_ttl = *(volatile const u32 *)&st->cfg.lan_ttl;
        u32 wan_ttl = *(volatile const u32 *)&st->cfg.wan_ttl;

        u32 found_way = RT_CACHE_WAYS;
        u32 found_last = 0;
        struct route6_cache_value snap = {0};

#pragma unroll
        for (u32 step = 0; step < RT_CACHE_WAYS; step++) {
            if (likely(m == 0ULL)) break;
            u32 w = rt_cache_first_way64(m);
            m &= m - 1ULL;

            struct rt_cache_slot_v6 __arena *sl =
                (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off + (w << 6));
            u32 sl_ports = *(volatile const u32 *)&sl->local_port;
            if (rt6_slot_addr_eq(sl, a) && (!is_l2 || (sl_ports == ports && sl->proto == proto))) {
                bool is_pin = (pbits & (1U << w)) != 0U;
                u32 g = sl->gen;
                u32 ls = sl->last_seen;
                u32 ifidx = sl->ifindex;
                u32 ttl = is_pin ? wan_ttl : lan_ttl;
                if ((is_pin || ifidx != 0U) && g == (is_pin ? wan_gen : lan_gen) &&
                    (ttl == 0U || ls == 0U || (u32)(now - ls) <= ttl)) {
                    u8 fl = sl->flags;
                    snap.mark_value = sl->mark_value;
                    snap.has_mac = (fl & RT_SLOT_FLAG_HAS_MAC) ? 1U : 0U;
                    snap.target_kind = rt_slot_target_kind_from_flags(fl);
                    snap.xdp_redirect_able = (fl & RT_SLOT_FLAG_XDP_REDIRECT) ? 1U : 0U;
                    snap.is_pinned = is_pin ? 1U : 0U;
                    snap.ifindex = ifidx;
                    snap.link_chain_id = sl->link_chain_id;
                    snap.qos = (u8)((fl >> 4) & 0x7U);
                    found_way = w;
                    found_last = ls;
                    break;
                }
            }
        }

        if (unlikely(rt_cache_load_u64_acq(&ctrl->seq) != s1)) continue;
        if (found_way == RT_CACHE_WAYS) return 1;

        u8 wbit = (u8)(1U << found_way);
        if (unlikely(!(rbits & wbit))) *(volatile u8 *)&st->ref_masks[flat_idx] = rbits | wbit;

        u32 ref_thr = *(volatile const u32 *)&st->cfg.refresh_ticks;
        if (unlikely(found_last == 0U || (ref_thr != 0U && (u32)(now - found_last) > ref_thr))) {
            struct rt_cache_slot_v6 __arena *sl =
                (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off +
                                                                     (found_way << 6));
            sl->last_seen = now ? now : 1U;
        }

        *out = snap;
        return 0;
    }
    return 2;
}

/* Lookup hierarchy:
 *   1. `L2` (connection-level 5-tuple / `0xFF`): holds both `FiveTuple` outbound
 *      `LAN` entries and inbound static-mapping `WAN_PIN` return entries.
 *   2. `L1` (address-level 2-tuple): holds `DstIp` outbound `LAN` entries only.
 * Connection-level `L2` strictly precedes address-level `L1`. */
static __always_inline bool rt_cache_lookup_v6(const struct in6_addr *local_addr,
                                               const struct in6_addr *remote_addr,
                                               __be16 local_port, __be16 remote_port, u8 proto,
                                               struct route6_cache_value *out) {
    struct rt_cache_ctrl_state *st = rt_cache_ctrl();
    if (unlikely(!st)) return false;

    u32 now = (u32)bpf_jiffies64();
    u64 a[4];
    rt6_pack_pair(local_addr, remote_addr, a);
    u64 h1 = rt_cache_hash_v6_pair(a);
    u32 b1 = (u32)h1 & (RT_CACHE_BUCKETS - 1U);

    u32 lan_gen = rt_cache_active_gen(&st->cfg.lan_gen);
    u32 wan_gen = rt_cache_active_gen(&st->cfg.wan_gen);

    if (*(volatile const u32 *)&st->l2_cnt_v6[b1] != 0U && proto != 0U) {
        u32 ports = ((u32)local_port) | (((u32)remote_port) << 16);
        u64 h2 = rt_cache_mix64(h1 ^ (((u64)ports << 16) | (u64)proto) ^ 0x94d049bb133111ebULL);
        u32 b2 = (u32)h2 & (RT_CACHE_BUCKETS - 1U);
        u8 tag2 = (u8)(h2 >> 56) | 0x80U;
        if (rt6_probe_bucket(st, RT_CACHE_TBL_V6_L2, b2,
                             RT_CACHE_OFF_V6_L2 + ((b2 * RT_CACHE_WAYS) << 6), tag2, true, a, ports,
                             proto, now, lan_gen, wan_gen, out) == 0)
            return true;
    }

    u8 tag1 = (u8)(h1 >> 56) | 0x80U;
    return rt6_probe_bucket(st, RT_CACHE_TBL_V6_L1, b1,
                            RT_CACHE_OFF_V6_L1 + ((b1 * RT_CACHE_WAYS) << 6), tag1, false, a, 0U,
                            0U, now, lan_gen, wan_gen, out) == 0;
}

static __always_inline void
rt6_write_entry_checked(const struct in6_addr *local_addr, const struct in6_addr *remote_addr,
                        __be16 local_port, __be16 remote_port, u8 proto, bool is_l2, bool is_wan,
                        u32 flow_mark, u32 ifindex, u8 has_mac, u8 target_kind, u16 link_chain_id,
                        bool has_valid_target, u8 qos, u32 expected_lan_gen,
                        u32 expected_rule_seq) {
    struct rt_cache_ctrl_state *st = rt_cache_ctrl();
    if (unlikely(!st)) return;

    u32 tbl_idx = is_l2 ? RT_CACHE_TBL_V6_L2 : RT_CACHE_TBL_V6_L1;
    u32 arena_base_off = is_l2 ? RT_CACHE_OFF_V6_L2 : RT_CACHE_OFF_V6_L1;

    u64 a[4];
    rt6_pack_pair(local_addr, remote_addr, a);
    u32 ports = is_l2 ? (((u32)local_port) | (((u32)remote_port) << 16)) : 0U;
    u8 key_proto = is_l2 ? proto : 0U;

    u64 h1 = rt_cache_hash_v6_pair(a);
    u32 new_b1 = (u32)h1 & (RT_CACHE_BUCKETS - 1U);
    u64 h = is_l2
                ? rt_cache_mix64(h1 ^ (((u64)ports << 16) | (u64)key_proto) ^ 0x94d049bb133111ebULL)
                : h1;
    u32 bidx = (u32)h & (RT_CACHE_BUCKETS - 1U);
    u8 want_tag = (u8)(h >> 56) | 0x80U;

    u32 flat_idx = tbl_idx * RT_CACHE_BUCKETS + bidx;
    struct rt_cache_ctrl_bucket *ctrl = &st->buckets[flat_idx];
    u64 s = rt_cache_load_u64_acq(&ctrl->seq);
    if (unlikely(s & 1ULL)) return;
    if (unlikely(__sync_val_compare_and_swap(&ctrl->seq, s, s | 1ULL) != s)) return;

    u32 now_raw = (u32)bpf_jiffies64();
    u32 now = now_raw ? now_raw : 1U;
    u32 lan_gen = rt_cache_active_gen(&st->cfg.lan_gen);
    u32 wan_gen = rt_cache_active_gen(&st->cfg.wan_gen);
    u32 lan_ttl = *(volatile const u32 *)&st->cfg.lan_ttl;
    u32 wan_ttl = *(volatile const u32 *)&st->cfg.wan_ttl;

    u32 bucket_byte_off = arena_base_off + ((bidx * RT_CACHE_WAYS) << 6);
    u32 hand = (u32)((s >> 53) & 7ULL);
    u8 pbits = (u8)(s >> 56);
    u8 rbits = *(volatile u8 *)&st->ref_masks[flat_idx];
    u64 tags = ctrl->tags;

    u32 hit_way = RT_CACHE_WAYS;
    u32 victim = RT_CACHE_WAYS;
    bool advance_hand = false;
    bool was_occupied = false;
    u32 old_b1 = 0;

    if (!is_wan && expected_lan_gen != 0U) {
        u32 cur_rule_seq = *(volatile const __u32 *)&st->cfg.lan_rule_seq;
        if (unlikely(lan_gen != expected_lan_gen || cur_rule_seq != expected_rule_seq)) {
            goto unlock;
        }
    }

    u64 m = rt_cache_swar_match8(tags, want_tag);
#pragma unroll
    for (u32 step = 0; step < RT_CACHE_WAYS; step++) {
        if (m == 0ULL) break;
        u32 w = rt_cache_first_way64(m);
        m &= m - 1ULL;
        struct rt_cache_slot_v6 __arena *sl =
            (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off + (w << 6));
        if (rt6_slot_addr_eq(sl, a) &&
            (!is_l2 || (*(const u32 *)&sl->local_port == ports && sl->proto == key_proto))) {
            hit_way = w;
            break;
        }
    }

    if (hit_way < RT_CACHE_WAYS) {
        struct rt_cache_slot_v6 __arena *sl =
            (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off + (hit_way << 6));
        bool slot_pin = (pbits & (1U << hit_way)) != 0U;
        u32 sl_ls = sl->last_seen;
        bool live_pin = slot_pin && sl->gen == wan_gen &&
                        (wan_ttl == 0U || sl_ls == 0U || (u32)(now - sl_ls) <= wan_ttl);
        bool live_lan = !slot_pin && sl->gen == lan_gen && sl->ifindex != 0U &&
                        (lan_ttl == 0U || sl_ls == 0U || (u32)(now - sl_ls) <= lan_ttl);

        if (is_wan) {
            if (live_lan) goto unlock;
            if (live_pin) {
                u8 fl = RT_SLOT_FLAG_PINNED;
                if (has_mac) fl |= RT_SLOT_FLAG_HAS_MAC;
                fl |= sl->flags & (RT_SLOT_FLAG_TARGET_KIND_LOW | RT_SLOT_FLAG_TARGET_KIND_HIGH);
                if (xdp_redirect_target_able(ifindex)) fl |= RT_SLOT_FLAG_XDP_REDIRECT;
                sl->ifindex = ifindex;
                sl->flags = fl;
                sl->link_chain_id = link_chain_id;
                sl->last_seen = now;
                *(volatile u8 *)&st->ref_masks[flat_idx] = rbits | (u8)(1U << hit_way);
                goto unlock;
            }
        } else {
            if (live_pin) goto unlock;
            if (live_lan) {
                sl->mark_value = flow_mark;
                if (has_valid_target) {
                    u8 fl = 0U;
                    if (has_mac) fl |= RT_SLOT_FLAG_HAS_MAC;
                    fl |= rt_slot_target_kind_flags(target_kind);
                    if (xdp_redirect_target_able(ifindex)) fl |= RT_SLOT_FLAG_XDP_REDIRECT;
                    if (qos) fl |= (u8)((qos & 7U) << 4);
                    sl->ifindex = ifindex;
                    sl->flags = fl;
                    sl->link_chain_id = link_chain_id;
                }
                sl->last_seen = now;
                *(volatile u8 *)&st->ref_masks[flat_idx] = rbits | (u8)(1U << hit_way);
                goto unlock;
            }
            if (!has_valid_target) goto unlock;
        }
        victim = hit_way;
        was_occupied = true;
        old_b1 = new_b1;
    } else {
        if (!is_wan && !has_valid_target) goto unlock;

        u64 empty_m = (~tags) & 0x8080808080808080ULL;
        u32 lan_mask = (~(u32)pbits) & 0xffU;
        if (empty_m != 0ULL) {
            victim = rt_cache_first_way64(empty_m);
        } else if (lan_mask != 0U) {
            u32 best_way = rt_cache_pick_way8(lan_mask, hand);
            u32 best_score = 0U;
#pragma clang loop unroll(disable)
            for (u32 step = 0; step < RT_CACHE_WAYS; step++) {
                u32 w = (hand + step) & 7U;
                if (!(lan_mask & (1U << w))) continue;
                struct rt_cache_slot_v6 __arena *sl =
                    (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off +
                                                                         (w << 6));
                u32 idle = (u32)(now - sl->last_seen);
                u32 score;
                if (sl->gen != lan_gen || sl->ifindex == 0U || (lan_ttl != 0U && idle > lan_ttl)) {
                    score = 0xffffffffU;
                } else {
                    score = (idle > 0x70000000U) ? 0x70000000U : idle;
                    if (!(rbits & (1U << w))) score += RT_CACHE_PROB_IDLE_BIAS;
                }
                if (score > best_score) {
                    best_score = score;
                    best_way = w;
                }
            }
            victim = best_way;
            advance_hand = true;
            was_occupied = true;
        } else {
            u32 exp_way = RT_CACHE_WAYS;
#pragma clang loop unroll(disable)
            for (u32 w = 0; w < RT_CACHE_WAYS; w++) {
                struct rt_cache_slot_v6 __arena *sl =
                    (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off +
                                                                         (w << 6));
                if (sl->gen != wan_gen || (wan_ttl != 0U && (u32)(now - sl->last_seen) > wan_ttl)) {
                    pbits &= (u8) ~(1U << w);
                    exp_way = w;
                    break;
                }
            }
            if (exp_way < RT_CACHE_WAYS) {
                victim = exp_way;
                was_occupied = true;
            } else if (is_wan) {
                victim = hand;
                advance_hand = true;
                was_occupied = true;
            } else {
                goto unlock;
            }
        }
    }

    victim &= 7U;
    {
        struct rt_cache_slot_v6 __arena *sl =
            (struct rt_cache_slot_v6 __arena *)rt_cache_arena_at(bucket_byte_off + (victim << 6));
        if (is_l2 && hit_way == RT_CACHE_WAYS && was_occupied) {
            const u64 __arena *ow = (const u64 __arena *)&sl->local_addr;
            old_b1 = (u32)rt6_hash_words(ow[0], ow[1], ow[2], ow[3]) & (RT_CACHE_BUCKETS - 1U);
        }

        u8 fl = is_wan ? RT_SLOT_FLAG_PINNED : 0U;
        if (has_mac) fl |= RT_SLOT_FLAG_HAS_MAC;
        fl |= rt_slot_target_kind_flags(target_kind);
        if (xdp_redirect_target_able(ifindex)) fl |= RT_SLOT_FLAG_XDP_REDIRECT;
        if (qos) fl |= (u8)((qos & 7U) << 4);

        u32 target_gen = is_wan ? wan_gen : lan_gen;
        sl->gen = target_gen;
        if (unlikely(*(volatile const u32 *)&sl->gen == 0U)) {
            was_occupied = false;
            goto unlock;
        }

        if (is_l2 && hit_way == RT_CACHE_WAYS && (!was_occupied || old_b1 != new_b1))
            __sync_fetch_and_add(&st->l2_cnt_v6[new_b1], 1U);

        u64 __arena *dw = (u64 __arena *)&sl->local_addr;
        dw[0] = a[0];
        dw[1] = a[1];
        dw[2] = a[2];
        dw[3] = a[3];
        *(u32 *)&sl->local_port = ports;
        sl->proto = key_proto;
        sl->flags = fl;
        sl->link_chain_id = link_chain_id;
        sl->mark_value = flow_mark;
        sl->ifindex = ifindex;
        sl->last_seen = now;

        u32 shift = victim << 3;
        ctrl->tags = (tags & ~(0xffULL << shift)) | ((u64)want_tag << shift);

        u8 wbit = (u8)(1U << victim);
        if (is_wan) {
            pbits |= wbit;
            *(volatile u8 *)&st->ref_masks[flat_idx] = rbits | wbit;
        } else {
            pbits &= (u8)~wbit;
            *(volatile u8 *)&st->ref_masks[flat_idx] = rbits & (u8)~wbit;
        }

        if (advance_hand) hand = (victim + 1U) & 7U;
    }

unlock:;
    u64 next_s = rt_cache_pack_seq(s, hand, pbits);
    (void)__sync_val_compare_and_swap(&ctrl->seq, s | 1ULL, next_s);

    if (is_l2 && hit_way == RT_CACHE_WAYS && was_occupied && old_b1 != new_b1)
        __sync_fetch_and_add(&st->l2_cnt_v6[old_b1], -1);
}

static __always_inline void rt6_write_entry(const struct in6_addr *local_addr,
                                            const struct in6_addr *remote_addr, __be16 local_port,
                                            __be16 remote_port, u8 proto, bool is_l2, bool is_wan,
                                            u32 flow_mark, u32 ifindex, u8 has_mac, u8 target_kind,
                                            u16 link_chain_id, bool has_valid_target, u8 qos) {
    rt6_write_entry_checked(local_addr, remote_addr, local_port, remote_port, proto, is_l2, is_wan,
                            flow_mark, ifindex, has_mac, target_kind, link_chain_id,
                            has_valid_target, qos, 0U, 0U);
}

#endif /* __LD_ROUTE6_CACHE_H__ */
