// Differential probe for the BPF-side `wan_trie` reader (`map/wan_trie.h`):
// the Rust test publishes the entry set into this program's arena through
// the mmap, then replays its case matrix via BPF_PROG_TEST_RUN and compares
// the returned root against the userspace `reference_lpm` — proving the C
// `wan_trie_resolve` walk and the `wan_trie_key_v4/ppp` layouts agree
// with the Rust builder, on a real kernel.
//
// Packet layout — every multi-byte payload field is in NETWORK byte order,
// exactly as it sits on the wire (payload byte j is trie key byte j):
//   [0]     mode: 0 raw 8-byte key, 1 ipv4 daddr, 2 pppoe (ifindex, session)
//   [1..8]  padding
//   [8..16] payload
//
// Returns the resolved dispatch root (0 = miss), or 0xFFFFFFFF when the
// request itself is malformed (short packet / unknown mode).
//
// Also hosts the sink pairs used by the xdp_wan_intro /
// tc_wan_ingress_intro dispatch tests.

#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "map/wan_trie.h"

#define PROBE_BAD_KEY 0xFFFFFFFFu

WAN_TRIE_DECLARE(wan_trie_arena);

SEC("xdp")
int test_wan_trie_probe(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if ((void *)(data + 16) > data_end) {
        return PROBE_BAD_KEY;
    }

    u8 mode = *(u8 *)data;
    u64 key = 0;
    __builtin_memcpy(&key, data + 8, 8);

    switch (mode) {
    case 0:
        break;
    case 1: {
        __be32 daddr;
        __builtin_memcpy(&daddr, data + 8, 4);
        key = wan_trie_key_v4(daddr);
        break;
    }
    case 2: {
        __be32 ifindex_be;
        __be16 session;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&session, data + 12, 2);
        key = wan_trie_key_ppp(bpf_ntohl(ifindex_be), session);
        break;
    }
    case 3: {
        /* Single-VLAN + IPv4: [8..12]=ifindex_be, [12..14]=vid_be, [16..20]=daddr */
        if ((void *)(data + 24) > data_end) return PROBE_BAD_KEY;
        __be32 ifindex_be, daddr;
        __be16 vid_be;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&vid_be, data + 12, 2);
        __builtin_memcpy(&daddr, data + 16, 4);
        u64 k0 = wan_trie_key_vlan1_5b(bpf_ntohl(ifindex_be), bpf_ntohs(vid_be));
        return wan_trie_resolve_vlan1(wan_trie_table(&wan_trie_arena), k0, wan_trie_key_v4(daddr));
    }
    case 4: {
        /* Single-VLAN + IPv6: [8..12]=ifindex_be, [12..14]=vid_be, [16..24]=prefix64 */
        if ((void *)(data + 24) > data_end) return PROBE_BAD_KEY;
        __be32 ifindex_be;
        __be16 vid_be;
        u64 p64 = 0;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&vid_be, data + 12, 2);
        __builtin_memcpy(&p64, data + 16, 8);
        u64 k0 = wan_trie_key_vlan1_5b(bpf_ntohl(ifindex_be), bpf_ntohs(vid_be));
        return wan_trie_resolve_vlan1(wan_trie_table(&wan_trie_arena), k0, p64);
    }
    case 5: {
        /* Single-VLAN + PPPoE (8B single-walk!): [8..12]=ifindex_be, [12..14]=vid_be,
         * [14..16]=session */
        __be32 ifindex_be;
        __be16 vid_be, session;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&vid_be, data + 12, 2);
        __builtin_memcpy(&session, data + 14, 2);
        key = wan_trie_key_vlan1_ppp(bpf_ntohl(ifindex_be), bpf_ntohs(vid_be), session);
        break;
    }
    case 6: {
        /* QinQ + IPv4: [8..12]=ifindex_be, [12..14]=svid_be, [14..16]=cvid_be, [16..20]=daddr */
        if ((void *)(data + 24) > data_end) return PROBE_BAD_KEY;
        __be32 ifindex_be, daddr;
        __be16 svid_be, cvid_be;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&svid_be, data + 12, 2);
        __builtin_memcpy(&cvid_be, data + 14, 2);
        __builtin_memcpy(&daddr, data + 16, 4);
        u64 k0 =
            wan_trie_key_vlan2_7b(bpf_ntohl(ifindex_be), bpf_ntohs(svid_be), bpf_ntohs(cvid_be));
        return wan_trie_resolve_vlan2(wan_trie_table(&wan_trie_arena), k0, wan_trie_key_v4(daddr));
    }
    case 7: {
        /* QinQ + IPv6: [8..12]=ifindex_be, [12..14]=svid_be, [14..16]=cvid_be, [16..24]=prefix64 */
        if ((void *)(data + 24) > data_end) return PROBE_BAD_KEY;
        __be32 ifindex_be;
        __be16 svid_be, cvid_be;
        u64 p64 = 0;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&svid_be, data + 12, 2);
        __builtin_memcpy(&cvid_be, data + 14, 2);
        __builtin_memcpy(&p64, data + 16, 8);
        u64 k0 =
            wan_trie_key_vlan2_7b(bpf_ntohl(ifindex_be), bpf_ntohs(svid_be), bpf_ntohs(cvid_be));
        return wan_trie_resolve_vlan2(wan_trie_table(&wan_trie_arena), k0, p64);
    }
    case 8: {
        /* QinQ + PPPoE: [8..12]=ifindex_be, [12..14]=svid_be, [14..16]=cvid_be, [16..18]=session */
        if ((void *)(data + 24) > data_end) return PROBE_BAD_KEY;
        __be32 ifindex_be;
        __be16 svid_be, cvid_be, session;
        __builtin_memcpy(&ifindex_be, data + 8, 4);
        __builtin_memcpy(&svid_be, data + 12, 2);
        __builtin_memcpy(&cvid_be, data + 14, 2);
        __builtin_memcpy(&session, data + 16, 2);
        u64 k0 =
            wan_trie_key_vlan2_7b(bpf_ntohl(ifindex_be), bpf_ntohs(svid_be), bpf_ntohs(cvid_be));
        return wan_trie_resolve_vlan2(wan_trie_table(&wan_trie_arena), k0,
                                      wan_trie_key_vlan_ppp(session));
    }
    default:
        return PROBE_BAD_KEY;
    }

    return wan_trie_resolve(wan_trie_table(&wan_trie_arena), key);
}

/* Sink A for chain-root slot assertions: flips packet byte 0. */
SEC("xdp")
int test_xdp_sink_a(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if ((void *)(data + 1) > data_end) {
        return XDP_DROP;
    }
    *(u8 *)data ^= 0xff;
    return XDP_PASS;
}

/* Sink B (distinct flip byte): lets one test tell two roots apart. */
SEC("xdp")
int test_xdp_sink_b(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if ((void *)(data + 2) > data_end) {
        return XDP_DROP;
    }
    *(u8 *)(data + 1) ^= 0xff;
    return XDP_PASS;
}

SEC("tc/ingress")
int test_tc_sink_a(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if ((void *)(data + 1) > data_end) {
        return TC_ACT_SHOT;
    }
    *(u8 *)data ^= 0xff;
    return TC_ACT_OK;
}

SEC("tc/ingress")
int test_tc_sink_b(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if ((void *)(data + 2) > data_end) {
        return TC_ACT_SHOT;
    }
    *(u8 *)(data + 1) ^= 0xff;
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
