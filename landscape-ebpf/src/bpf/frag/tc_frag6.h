// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LAND_NAT_TC_FRAG6_H
#define LAND_NAT_TC_FRAG6_H

#include "frag/frag6_lan.h"
#include "frag/frag6_wan.h"

/*
 * Bidirectional IPv6 fragment cache facade for NAT stages that attach on both
 * LAN -> WAN and WAN -> LAN paths. Programs that only operate on one direction
 * should include `frag6_lan.h` or `frag6_wan.h` directly.
 */
static __always_inline void frag6_cache_store(const struct in6_addr *src_addr,
                                              const struct in6_addr *dst_addr, __be32 frag_id,
                                              __u8 proto, __u8 frag_next_header, __be16 src_port,
                                              __be16 dst_port, __u8 has_ports, __u8 direction) {
    if (direction == LAND_FRAG_FROM_LAN)
        frag6_cache_lan_store(src_addr, dst_addr, frag_id, proto, frag_next_header, src_port,
                              dst_port, has_ports);
    else
        frag6_cache_wan_store(src_addr, dst_addr, frag_id, proto, frag_next_header, src_port,
                              dst_port, has_ports);
}

/* Store first-fragment metadata extracted by the reader only after NAT6 authorizes the flow. */
static __always_inline void frag6_cache_store_first(const struct ip6_scan_offsets *off,
                                                    const struct in6_addr *src_addr,
                                                    const struct in6_addr *dst_addr, __be16 sport,
                                                    __be16 dport, __u8 direction) {
    if (unlikely(off->frag_code == LAND_FRAG_FIRST && off->ports_valid))
        frag6_cache_store(src_addr, dst_addr, off->frag_id, off->l4_protocol, off->frag_next_header,
                          sport, dport, 1, direction);
}

/*
 * Restore the first fragment's metadata. A cache entry whose Fragment header
 * type does not match the current non-initial fragment is rejected; this
 * narrows identification collisions without putting the protocol in the key.
 * For ICMPv6, src_port carries the Echo identifier.
 */
static __always_inline int frag6_cache_lookup(const struct in6_addr *src_addr,
                                              const struct in6_addr *dst_addr, __be32 frag_id,
                                              __u8 frag_next_header, __u8 direction,
                                              struct frag6_cache_value *out) {
    if (direction == LAND_FRAG_FROM_LAN)
        return frag6_cache_lan_lookup(src_addr, dst_addr, frag_id, frag_next_header, out);
    return frag6_cache_wan_lookup(src_addr, dst_addr, frag_id, frag_next_header, out);
}

#endif /* LAND_NAT_TC_FRAG6_H */
