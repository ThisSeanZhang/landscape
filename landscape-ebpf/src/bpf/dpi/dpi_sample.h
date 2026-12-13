/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LAND_DPI_SAMPLE_H
#define LAND_DPI_SAMPLE_H

/*
 * DPI first-bytes sampler (PoC).
 *
 * Only the connection ORIGINATOR's direction is sampled (client -> server):
 * the LAN side for outbound connections, the WAN side for inbound ones
 * (static / port-forward mappings). The NAT stage passes `dir` accordingly
 * and calls this only for packets travelling in the originator direction.
 *
 *  - TCP: the originator's SYN records its ISN in the CT. Afterwards only
 *    segments whose stream offset `seq - (isn + 1)` falls inside
 *    [0, DPI_TCP_WINDOW) are sampled, at most DPI_TCP_MAX_SAMPLES times
 *    (bounds retransmission storms). The first segment beyond the window
 *    saturates the counter. Without a known ISN (SYN seen by another path)
 *    it falls back to "first DPI_TCP_MAX_SAMPLES payload segments" and the
 *    event carries no stream offset.
 *  - UDP: the first DPI_UDP_MAX_SAMPLES datagrams (a post-quantum QUIC
 *    ClientHello spans two Initial packets).
 *
 * Pure ACKs / SYNs never consume a sample, but every inspected originator
 * packet counts towards DPI_MAX_INSPECT. Once sampling is over the CT's
 * `pkts` is DPI_CT_DONE and NAT call sites skip the sampler via
 * dpi_packets() without touching the packet.
 *
 * The kernel never classifies: userspace reassembles by stream offset and
 * extracts SNI / Host / ALPN. Gated by the `dpi_enabled` rodata knob so a
 * disabled loader lets the verifier dead-code-eliminate the sampler.
 */

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "dpi/dpi_types.h"

#ifndef likely
#define likely(x) __builtin_expect(!!(x), 1)
#endif

/* Originator-direction stream bytes sampled for TCP. */
#define DPI_TCP_WINDOW 4096U
#define DPI_TCP_MAX_SAMPLES 4U
#define DPI_UDP_MAX_SAMPLES 3U
/* Originator packets (incl. SYN / pure ACKs) inspected before giving up. */
#define DPI_MAX_INSPECT 16U
/* Max L4 payload bytes copied per sample; covers a full-MSS TCP segment. */
#define DPI_SNAP_LEN 2048U

#define DPI_L3_IPV4 0U
#define DPI_L3_IPV6 1U

/* Which side originated the connection; payload flows originator -> peer. */
#define DPI_DIR_FROM_LAN 0U
#define DPI_DIR_FROM_WAN 1U

/* The packet payload was longer than DPI_SNAP_LEN and got cut. */
#define DPI_FLAG_TRUNCATED 0x01U
/* `stream_off` is valid (TCP with a known originator ISN). */
#define DPI_FLAG_HAS_OFFSET 0x02U

/*
 * Wire layout shared with `landscape-ebpf/src/dpi/mod.rs`.
 * Addresses are carried as in6 like `napt_metric_event` (v4 in word 0);
 * ports are host byte order. `src` is always the LAN (internal) side so the
 * tuple matches the CT key; `dir` says which side the payload came from.
 */
struct dpi_sample_event {
    struct in6_addr src_addr;
    struct in6_addr dst_addr;
    __u16 src_port;
    __u16 dst_port;
    __u8 l3_proto;
    __u8 l4_proto;
    __u8 pkt_idx;
    __u8 flags;
    __u32 ifindex;
    __u32 tcp_seq;
    __u64 create_time;
    __u16 payload_len; /* full L4 payload length of the packet (saturated) */
    __u16 cap_len;     /* bytes valid in data[] */
    __u32 stream_off;  /* offset from originator ISN + 1 (DPI_FLAG_HAS_OFFSET) */
    __u8 dir;          /* DPI_DIR_* */
    __u8 version;      /* v0 had seven zero bytes after dir */
    __u8 _pad[2];
    __u32 generation;
    __u8 data[DPI_SNAP_LEN];
};

_Static_assert(sizeof(struct dpi_sample_event) == 72 + DPI_SNAP_LEN, "dpi sample wire size");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23);
} dpi_sample_events SEC(".maps");

const volatile bool dpi_enabled = false;

/* Connection 4-tuple in CT orientation (internal = LAN side). */
struct dpi_tuple4 {
    __be32 internal_addr;
    __be32 remote_addr;
    __be16 internal_port;
    __be16 remote_port;
};

/*
 * Sample one originator-direction IPv4 packet for a CT entry. Header fields
 * are read via direct packet access: the NAT reader already pulled L3 + the
 * fixed L4 header into the linear area. A losing CAS drops just this sample.
 * Late ringbuf submissions retain the generation they committed against.
 */
static __always_inline void dpi_sample_tc4(struct __sk_buff *skb, __u32 l3_offset, __u32 l4_offset,
                                           __u8 l4_proto, const struct dpi_tuple4 *tuple, __u8 dir,
                                           struct dpi_ct_state *st, __u64 snapshot,
                                           __u64 create_time, __u32 ifindex) {
    if (!dpi_enabled) return;

    __u8 max = l4_proto == IPPROTO_TCP ? DPI_TCP_MAX_SAMPLES : DPI_UDP_MAX_SAMPLES;
    __u8 idx = dpi_packets(snapshot);
    __u64 done = snapshot | (DPI_CT_DONE << DPI_CT_PKT_SHIFT);
    if (((snapshot >> DPI_CT_SEEN_SHIFT) & 31) >= DPI_MAX_INSPECT) {
        __sync_bool_compare_and_swap(&st->word, snapshot, done);
        return;
    }
    __u64 next = snapshot + (1ULL << DPI_CT_SEEN_SHIFT);

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (l3_offset > 64 || l4_offset > 128) return;
    struct iphdr *iph = data + l3_offset;
    if ((void *)(iph + 1) > data_end) return;

    /* Trim L2 padding using the IP total length; GSO super-packets may carry 0. */
    __u32 end = skb->len;
    __u32 tot_len = bpf_ntohs(iph->tot_len);
    if (tot_len != 0 && l3_offset + tot_len < end) end = l3_offset + tot_len;

    __u32 payload_off;
    __u32 tcp_seq = 0;
    __u32 stream_off = 0;
    __u8 flags = 0;

    if (l4_proto == IPPROTO_TCP) {
        struct tcphdr *th = data + l4_offset;
        if ((void *)(th + 1) > data_end) return;
        tcp_seq = bpf_ntohl(th->seq);
        payload_off = l4_offset + ((__u32)th->doff << 2);

        if (th->syn) {
            if ((snapshot & DPI_CT_HAS_ISN) && (__u32)snapshot != tcp_seq) return;
            next |= DPI_CT_HAS_ISN | tcp_seq;
            flags |= DPI_FLAG_HAS_OFFSET; /* TFO data starts at offset 0 */
        } else if (snapshot & DPI_CT_HAS_ISN) {
            stream_off = tcp_seq - ((__u32)snapshot + 1);
            if (stream_off >= DPI_TCP_WINDOW) {
                /* Past the window (or stale): sampling is finished. */
                if (stream_off < 0x80000000U) next |= DPI_CT_DONE << DPI_CT_PKT_SHIFT;
                __sync_bool_compare_and_swap(&st->word, snapshot, next);
                return;
            }
            flags |= DPI_FLAG_HAS_OFFSET;
        }
    } else if (l4_proto == IPPROTO_UDP) {
        payload_off = l4_offset + sizeof(struct udphdr);
    } else {
        return;
    }

    if (payload_off >= end) {
        __sync_bool_compare_and_swap(&st->word, snapshot, next);
        return;
    }
    __u32 payload_len = end - payload_off;

    next += 1ULL << DPI_CT_PKT_SHIFT;
    if (idx + 1 >= max) next |= DPI_CT_DONE << DPI_CT_PKT_SHIFT;
    if (!__sync_bool_compare_and_swap(&st->word, snapshot, next)) return;

    struct dpi_sample_event *ev = bpf_ringbuf_reserve(&dpi_sample_events, sizeof(*ev), 0);
    if (!ev) {
        /* Consumer is behind: give up on this flow rather than retrying. */
        __sync_bool_compare_and_swap(&st->word, next, next | (DPI_CT_DONE << DPI_CT_PKT_SHIFT));
        return;
    }

    __u32 copy = payload_len;
    if (copy > DPI_SNAP_LEN) {
        copy = DPI_SNAP_LEN;
        flags |= DPI_FLAG_TRUNCATED;
    }
    /* copy is in [1, DPI_SNAP_LEN] here (payload_len >= 1). Re-derive the
     * bound arithmetically so it lives in the value itself: a branch-based
     * check can be lost when clang spills the pre-check register. */
    copy = ((copy - 1) & (DPI_SNAP_LEN - 1)) + 1;
    if (bpf_skb_load_bytes(skb, payload_off, ev->data, copy)) {
        bpf_ringbuf_discard(ev, 0);
        return;
    }

    __builtin_memset(&ev->src_addr, 0, sizeof(ev->src_addr));
    __builtin_memset(&ev->dst_addr, 0, sizeof(ev->dst_addr));
    ev->src_addr.in6_u.u6_addr32[0] = tuple->internal_addr;
    ev->dst_addr.in6_u.u6_addr32[0] = tuple->remote_addr;
    ev->src_port = bpf_ntohs(tuple->internal_port);
    ev->dst_port = bpf_ntohs(tuple->remote_port);
    ev->l3_proto = DPI_L3_IPV4;
    ev->l4_proto = l4_proto;
    ev->pkt_idx = idx;
    ev->flags = flags;
    ev->ifindex = ifindex;
    ev->tcp_seq = tcp_seq;
    ev->create_time = create_time;
    ev->payload_len = payload_len > 0xffffU ? 0xffffU : (__u16)payload_len;
    ev->cap_len = (__u16)copy;
    ev->stream_off = stream_off;
    ev->dir = dir;
    ev->version = 1;
    ev->generation = snapshot >> DPI_CT_GEN_SHIFT;
    __builtin_memset(ev->_pad, 0, sizeof(ev->_pad));
    bpf_ringbuf_submit(ev, 0);
}

#endif /* LAND_DPI_SAMPLE_H */
