// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LAND_NAT_TC_FRAG4_H
#define LAND_NAT_TC_FRAG4_H

#include "frag/frag4_lan.h"
#include "frag/frag4_wan.h"

/*
 * Bidirectional IPv4 fragment cache facade for NAT stages that attach on both
 * LAN -> WAN and WAN -> LAN paths. Programs that only operate on one direction
 * should include `frag4_lan.h` or `frag4_wan.h` directly.
 */
static __always_inline void frag4_cache_store(__be32 src_addr, __be32 dst_addr, __be16 ip_id,
                                              __u8 proto, __be16 src_port, __be16 dst_port,
                                              __u8 direction) {
    if (direction == LAND_FRAG_FROM_LAN)
        frag4_cache_lan_store(src_addr, dst_addr, ip_id, proto, src_port, dst_port);
    else
        frag4_cache_wan_store(src_addr, dst_addr, ip_id, proto, src_port, dst_port);
}

/* Store first-fragment metadata extracted by the reader only after NAT4 authorizes the flow. */
static __always_inline void frag4_cache_store_first(__be32 src_addr, __be32 dst_addr, __be16 ip_id,
                                                    __u8 proto, __be16 src_port, __be16 dst_port,
                                                    __u8 cacheable, __u8 direction) {
    if (unlikely(cacheable))
        frag4_cache_store(src_addr, dst_addr, ip_id, proto, src_port, dst_port, direction);
}

/* ADR 0016: a non-initial fragment takes its ports from its direction's cache. */
static __always_inline int frag4_cache_lookup(__be32 src_addr, __be32 dst_addr, __be16 ip_id,
                                              __u8 proto, __u8 direction, __be16 *src_port,
                                              __be16 *dst_port) {
    if (direction == LAND_FRAG_FROM_LAN)
        return frag4_cache_lan_lookup(src_addr, dst_addr, ip_id, proto, src_port, dst_port);
    return frag4_cache_wan_lookup(src_addr, dst_addr, ip_id, proto, src_port, dst_port);
}

#endif /* LAND_NAT_TC_FRAG4_H */
