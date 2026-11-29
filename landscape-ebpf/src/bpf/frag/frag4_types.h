// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LAND_FRAG4_TYPES_H
#define LAND_FRAG4_TYPES_H

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "frag/frag.h"

/*
 * First-fragment translation cache layout (ADR 0016). A non-initial IPv4
 * fragment has no transport header, so it cannot perform the port lookup
 * itself. The first fragment records the pre-translation transport ports (or
 * ICMP Query identifier); later fragments use IPv4 source, destination,
 * identification, and protocol in the per-direction LRU map (`frag4_lan.h` or
 * `frag4_wan.h`) to recover that metadata.
 */
struct frag4_cache_key {
    __be32 src_addr;
    __be32 dst_addr;
    __be16 ip_id;
    __u8 proto;
    __u8 pad[1];
};

struct frag4_cache_value {
    __be16 src_port;
    __be16 dst_port;
};

_Static_assert(sizeof(struct frag4_cache_key) == 12, "frag4_cache_key must be 12 bytes");
_Static_assert(sizeof(struct frag4_cache_value) == 4, "frag4_cache_value must be 4 bytes");

/* RFC 791 §3.1 identification, addresses, and protocol identify a datagram's
 * fragments without relying on the absent transport header. */
static __always_inline void frag4_cache_key_init(struct frag4_cache_key *key, __be32 src_addr,
                                                 __be32 dst_addr, __be16 ip_id, __u8 proto) {
    key->src_addr = src_addr;
    key->dst_addr = dst_addr;
    key->ip_id = ip_id;
    key->proto = proto;
}

#endif /* LAND_FRAG4_TYPES_H */
