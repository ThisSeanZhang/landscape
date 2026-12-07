#ifndef __LD_MAP_WAN_TRIE_H__
#define __LD_MAP_WAN_TRIE_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "map/arena.h"

/* Node pool size per half. All programs (production and bench) use the
 * default 2048, i.e. a ~4.2MB arena per loaded program. To shrink it,
 * define WAN_TRIE_POOL_NODES before including this header AND keep
 * WAN_TRIE_POOL_NODES in src/maps/wan_trie/types.rs in sync — the
 * mapping capacity checks and the layout tests catch drift.
 */
#ifndef WAN_TRIE_POOL_NODES
#define WAN_TRIE_POOL_NODES 2048
#endif

/* Stride-8 (256-way) multibit trie over the first 64 bits of the IPv6
 * destination address, carried by an arena.
 *
 * Layout invariants that keep the data-plane walk short and simple:
 * - Node position encodes the prefix: a node reached after k bytes covers
 *   the first k*8 bits, so byte-aligned prefixes need no per-node matchlen
 *   recompute (unlike the kernel's stride-1 lpm_trie).
 * - A node is a pure 256-way child table, exactly 1024B, so node addressing
 *   is `idx << 10`: no multiplies on the dependent path.
 * - Values live in a parallel `vals` array and are INHERITED at build time:
 *   vals[idx] is already the LPM answer for any dst reaching node idx, so
 *   the walk reads exactly one value, at the very end, off the critical path.
 * - Non-byte-aligned prefix lengths (/49../55, /57../63, ...) are supported
 *   through control-plane prefix expansion: a /plen = 8k+r prefix is stored
 *   as 2^(8-r) virtual byte-aligned entries at depth k+1 (<= 128 copies).
 *   Shorter prefixes are inserted first so longer ones overwrite: nesting
 *   keeps exact LPM semantics.
 *
 * child[] stores node_index + 1 (0 = absent); vals[] stores the dispatch
 * root (0 = miss). Arrays are chunked to <= 32 per dimension so the
 * generated rust skel's Default derive compiles; both sides address them
 * flat (BPF via pointer arithmetic, Rust via index helpers).
 *
 * Readers pick a half via `cur` (aligned u32 load/store is atomic); the
 * control plane fills the spare half, then flips `cur` last.
 */
struct wan_trie_node {
    u32 child[8][32];
};

struct wan_trie_half {
    u32 node_cnt;
    struct wan_trie_node nodes[2][32][32];
    u32 vals[2][32][32];
};

struct wan_trie_tbl {
    u32 cur;
    u32 pad;
    struct wan_trie_half halves[2];
};

/* One lookup: at most 8 dependent child loads plus one final vals load.
 * `dst64` is the raw first 8 bytes of daddr as a u64 register (the value
 * BPF gets from memcpy; on x86 packet byte j sits in bits 8j..8j+7).
 */
static __always_inline u32 wan_trie_resolve(struct wan_trie_tbl __arena *tbl, u64 dst64) {
    struct wan_trie_half __arena *h = &tbl->halves[tbl->cur & 1];
    struct wan_trie_node __arena *pool = &h->nodes[0][0][0];
    u32 __arena *vals = &h->vals[0][0][0];

    /* Pre-extract the 8 key bytes: independent shifts, off the chain. */
    u8 b[8];
#pragma unroll
    for (u32 j = 0; j < 8; j++) {
        b[j] = (dst64 >> (8 * j)) & 0xff;
    }

    u32 idx = 0;
    struct wan_trie_node __arena *node = pool;
#pragma unroll
    for (u32 k = 0; k < 8; k++) {
        u32 c = node->child[b[k] >> 5][b[k] & 31];
        if (c == 0 || c > WAN_TRIE_POOL_NODES) {
            break;
        }
        idx = c - 1;
        node = pool + idx; /* idx * 1024 = idx << 10 */
    }

    /* vals[idx] already carries the longest covering prefix's root. */
    return vals[idx];
}

/* Namespace tags for non-IPv6 keys: the first key byte. All live in
 * IETF-reserved IPv6 space (0000::/8 .. 0300::/8), so they can never
 * collide with a real IPv6 prefix; the Rust builder additionally
 * rejects v6 entries whose masked byte0 is below 0x04.
 *   0x00: untagged IPv4
 *   0x01: single-VLAN (802.1Q) prefix (5 bytes) + inner v4/v6/ppp key
 *   0x02: double-VLAN (QinQ) prefix (7 bytes) + inner v4/v6/ppp key
 *   0x03: untagged PPPoE (ifindex, session), or inner PPPoE session under VLAN
 */
#define WAN_TRIE_TAG_V4 0x00
#define WAN_TRIE_TAG_VLAN1 0x01
#define WAN_TRIE_TAG_VLAN2 0x02
#define WAN_TRIE_TAG_PPP 0x03

/* Key layout, in walk order (resolve reads key byte j from bits 8j..8j+7,
 * i.e. packet byte j sits in the LOW end of the u64 register on LE):
 *   IPv6        [ a0 a1 a2 a3 a4 a5 a6 a7 ]                  plen 0..64,   up to 8 hops
 *   IPv4        [ 00 | a  b  c  d | 0  0  0 ]                plen 8+n,     up to 5 hops
 *   ppp         [ 03 | i0 i1 i2 i3 | s0 s1 | 0 ]             plen 56,      7 hops
 *   vlan1_5b    [ 01 | (ifindex_20b<<12 | vid_12b)(4B BE) ]  5B prefix + inner k1
 *   vlan1+ppp   [ 01 | (ifindex_20b<<12 | vid_12b)(4B BE) | 03 | s0 s1 ]   plen 64, 8 hops (1x
 * u64!) vlan2_7b    [ 02 | ifindex_24b(3B BE) | (s_vid<<12|c_vid)(3B BE) ]     7B prefix + inner k1
 *   vlan_ppp k1 [ 03 | s0 s1 | 0 0 0 0 0 ]                   3B inner key (ifindex is in k0)
 *
 * A big-endian header field loaded into a register already packs its
 * packet bytes ascending (byte j at bits 8j), so it just shifts up by one
 * byte behind the tag.
 */
static __always_inline u64 wan_trie_key_v4(__be32 daddr) {
    return WAN_TRIE_TAG_V4 | ((u64)daddr << 8);
}

/* PPPoE session ids are assigned per-link by the BRAS, so the key is
 * (ingress ifindex, session): all sessions of one NIC cluster under a
 * shared trie prefix, and the same session id on two NICs never collides.
 * ifindex goes in as a host-order u32 (bpf_htonl makes its key bytes
 * big-endian like every other payload); session stays big-endian from
 * the packet. */
static __always_inline u64 wan_trie_key_ppp(u32 ifindex, __be16 session) {
    return WAN_TRIE_TAG_PPP | ((u64)bpf_htonl(ifindex) << 8) | ((u64)session << 40);
}

/* Single-VLAN 5-byte prefix: [ 0x01 | (ifindex_20bit << 12 | vid_12bit)(4B BE) ]. */
static __always_inline u64 wan_trie_key_vlan1_5b(u32 ifindex, u16 vid) {
    u32 packed = ((ifindex & 0xfffff) << 12) | (vid & 0x0fff);
    return (u64)WAN_TRIE_TAG_VLAN1 | ((u64)bpf_htonl(packed) << 8);
}

/* Single-VLAN + PPPoE fits in a single 8-byte key (8 hops via wan_trie_resolve). */
static __always_inline u64 wan_trie_key_vlan1_ppp(u32 ifindex, u16 vid, __be16 session) {
    return wan_trie_key_vlan1_5b(ifindex, vid) | ((u64)WAN_TRIE_TAG_PPP << 40) |
           ((u64)session << 48);
}

/* Double-VLAN (QinQ) 7-byte prefix:
 * [ 0x02 | ifindex_24bit(3B BE) | (s_vid_12bit << 12 | c_vid_12bit)(3B BE) ].
 */
static __always_inline u64 wan_trie_key_vlan2_7b(u32 ifindex, u16 s_vid, u16 c_vid) {
    u32 if24 = bpf_htonl(ifindex & 0xffffff) >> 8;
    u32 vids = (((u32)(s_vid & 0x0fff)) << 12) | ((u32)(c_vid & 0x0fff));
    u32 vids24 = bpf_htonl(vids) >> 8;
    return (u64)WAN_TRIE_TAG_VLAN2 | ((u64)if24 << 8) | ((u64)vids24 << 32);
}

/* Inner PPPoE session key under a VLAN prefix (ifindex is already in k0). */
static __always_inline u64 wan_trie_key_vlan_ppp(__be16 session) {
    return (u64)WAN_TRIE_TAG_PPP | ((u64)session << 8);
}

static __always_inline u32 wan_trie_resolve_tail(struct wan_trie_node __arena *pool,
                                                 u32 __arena *vals, u32 idx, u64 k1) {
    u8 b1[8];
#pragma unroll
    for (u32 j = 0; j < 8; j++) {
        b1[j] = (k1 >> (8 * j)) & 0xff;
    }

    struct wan_trie_node __arena *node = pool + idx;
#pragma unroll
    for (u32 k = 0; k < 8; k++) {
        u32 c = node->child[b1[k] >> 5][b1[k] & 31];
        if (c == 0 || c > WAN_TRIE_POOL_NODES) {
            break;
        }
        idx = c - 1;
        node = pool + idx;
    }
    return vals[idx];
}

/* Single-VLAN lookup: walk 5 prefix bytes of k0 (short-circuiting to 0 on
 * miss), then walk up to 8 bytes of inner key k1. */
static __always_inline u32 wan_trie_resolve_vlan1(struct wan_trie_tbl __arena *tbl, u64 k0,
                                                  u64 k1) {
    struct wan_trie_half __arena *h = &tbl->halves[tbl->cur & 1];
    struct wan_trie_node __arena *pool = &h->nodes[0][0][0];
    u32 __arena *vals = &h->vals[0][0][0];

    u8 b0[5];
#pragma unroll
    for (u32 j = 0; j < 5; j++) {
        b0[j] = (k0 >> (8 * j)) & 0xff;
    }

    u32 idx = 0;
    struct wan_trie_node __arena *node = pool;
#pragma unroll
    for (u32 k = 0; k < 5; k++) {
        u32 c = node->child[b0[k] >> 5][b0[k] & 31];
        if (c == 0 || c > WAN_TRIE_POOL_NODES) {
            return 0;
        }
        idx = c - 1;
        node = pool + idx;
    }
    return wan_trie_resolve_tail(pool, vals, idx, k1);
}

/* Double-VLAN (QinQ) lookup: walk 7 prefix bytes of k0 (short-circuiting to 0
 * on miss), then walk up to 8 bytes of inner key k1. */
static __always_inline u32 wan_trie_resolve_vlan2(struct wan_trie_tbl __arena *tbl, u64 k0,
                                                  u64 k1) {
    struct wan_trie_half __arena *h = &tbl->halves[tbl->cur & 1];
    struct wan_trie_node __arena *pool = &h->nodes[0][0][0];
    u32 __arena *vals = &h->vals[0][0][0];

    u8 b0[7];
#pragma unroll
    for (u32 j = 0; j < 7; j++) {
        b0[j] = (k0 >> (8 * j)) & 0xff;
    }

    u32 idx = 0;
    struct wan_trie_node __arena *node = pool;
#pragma unroll
    for (u32 k = 0; k < 7; k++) {
        u32 c = node->child[b0[k] >> 5][b0[k] & 31];
        if (c == 0 || c > WAN_TRIE_POOL_NODES) {
            return 0;
        }
        idx = c - 1;
        node = pool + idx;
    }
    return wan_trie_resolve_tail(pool, vals, idx, k1);
}

/* Pages needed for the trie table (all sizes in bytes, rounded up). */
#define WAN_TRIE_ARENA_PAGES ((sizeof(struct wan_trie_tbl) + 4095) / 4096)

/* Dedicated trie arena. No __arena_global object: embedding the table would
 * put ~4.2 MB of zero data into every ELF and generated Rust skeleton.
 * libbpf owns the seed mapping; other intros reuse its FD.
 */
#define WAN_TRIE_DECLARE(map_name)                                                                 \
    struct {                                                                                       \
        __uint(type, BPF_MAP_TYPE_ARENA_V);                                                        \
        __uint(key_size, 0);                                                                       \
        __uint(value_size, 0);                                                                     \
        __uint(max_entries, WAN_TRIE_ARENA_PAGES);                                                 \
        __uint(map_flags, BPF_F_MMAPABLE);                                                         \
    } map_name SEC(".maps")

/* The pinned vmlinux headers can contain only a forward declaration of
 * bpf_arena. A CO-RE flavor needs just the field we read, not its host layout.
 */
struct bpf_arena___wan_trie {
    u64 user_vm_start;
} __attribute__((preserve_access_index));

/* Upstream arena_base() pattern. CO-RE relocates user_vm_start, so this
 * refers to the actual reused map's start, independent of global placement.
 */
static __always_inline struct wan_trie_tbl __arena *wan_trie_table(void *map) {
    struct wan_trie_tbl __arena *tbl =
        (struct wan_trie_tbl __arena *)((struct bpf_arena___wan_trie *)map)->user_vm_start;
    ARENA_CAST_KERN(tbl);
    return tbl;
}

#endif /* __LD_MAP_WAN_TRIE_H__ */
