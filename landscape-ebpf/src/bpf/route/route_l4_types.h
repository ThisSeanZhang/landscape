// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef __LD_ROUTE_L4_TYPES_H__
#define __LD_ROUTE_L4_TYPES_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "base/ipv4.h"
#include "base/ipv6.h"
#include "base/l4.h"
#include "route/route4_context.h"
#include "route/route6_context.h"

static __always_inline __u64 route_pack_l4_res(__be16 sport, __be16 dport, __u8 proto,
                                               __u8 frag_flags) {
    return ((__u64)(__u16)sport) | (((__u64)(__u16)dport) << 16) | (((__u64)proto) << 32) |
           (((__u64)frag_flags) << 40);
}

/* True when an IPv6 Fragment Header's `nexthdr` is a port-bearing L4 protocol
 * or an extension header walked by `ip6_scan_ext`, requiring fragment-cache
 * metadata on non-initial fragments. Direct portless protocols (GRE, ESP, AH,
 * SCTP, ...) map straight to `ROUTE_L4_PROTO_PORTLESS`. */
static __always_inline bool route_ip6_frag_next_needs_cache(__u8 frag_next) {
    return frag_next == IPV6_NH_TCP || frag_next == IPV6_NH_UDP || frag_next == IPV6_NH_ICMPV6 ||
           frag_next == IPV6_NH_HOPOPTS || frag_next == IPV6_NH_ROUTING ||
           frag_next == IPV6_NH_FRAGMENT || frag_next == IPV6_NH_DSTOPTS;
}

#endif /* __LD_ROUTE_L4_TYPES_H__ */
