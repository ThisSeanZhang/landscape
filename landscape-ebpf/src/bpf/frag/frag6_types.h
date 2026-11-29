// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LAND_FRAG6_TYPES_H
#define LAND_FRAG6_TYPES_H

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "base/ipv6.h"
#include "frag/frag.h"

/*
 * First-fragment metadata cache layout (ADR 0022, amended by ADR 0025).
 *
 * A non-initial IPv6 fragment has no transport header, so it cannot read the
 * ports directly. The first fragment records the final protocol and ports in
 * the per-direction LRU map (`frag6_lan.h` or `frag6_wan.h`); a later fragment
 * uses the addresses and Fragment identification to recover them.
 */

#define NPTV6_FRAG_FLAG_HAS_PORTS 0x01U
#define NPTV6_FRAG_FLAG_ICMP 0x02U

struct frag6_cache_key {
    struct in6_addr src_addr;
    struct in6_addr dst_addr;
    __be32 frag_id;
};

_Static_assert(sizeof(struct frag6_cache_key) == 36, "frag6_cache_key must be 36 bytes");

struct frag6_cache_value {
    __be16 src_port;
    __be16 dst_port;
    __u8 proto;
    __u8 frag_next_header;
    __u8 flags;
    __u8 pad[1];
};

_Static_assert(sizeof(struct frag6_cache_value) == 8, "frag6_cache_value must be 8 bytes");

static __always_inline void frag6_cache_key_init(struct frag6_cache_key *key,
                                                 const struct in6_addr *src_addr,
                                                 const struct in6_addr *dst_addr, __be32 frag_id) {
    key->src_addr = *src_addr;
    key->dst_addr = *dst_addr;
    key->frag_id = frag_id;
}

static __always_inline void frag6_cache_value_init(struct frag6_cache_value *value, __u8 proto,
                                                   __u8 frag_next_header, __be16 src_port,
                                                   __be16 dst_port, __u8 has_ports) {
    value->src_port = src_port;
    value->dst_port = dst_port;
    value->proto = proto;
    value->frag_next_header = frag_next_header;
    value->flags = 0;
    value->pad[0] = 0;
    if (has_ports) value->flags |= NPTV6_FRAG_FLAG_HAS_PORTS;
    if (proto == IPV6_NH_ICMPV6) value->flags |= NPTV6_FRAG_FLAG_ICMP;
}

#endif /* LAND_FRAG6_TYPES_H */
