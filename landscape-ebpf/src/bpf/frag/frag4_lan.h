// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LAND_FRAG4_LAN_H
#define LAND_FRAG4_LAN_H

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "frag/frag4_types.h"

/* LAN -> WAN outbound IPv4 first-fragment port cache. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct frag4_cache_key);
    __type(value, struct frag4_cache_value);
} frag4_cache_lan SEC(".maps");

static __always_inline void frag4_cache_lan_store(__be32 src_addr, __be32 dst_addr, __be16 ip_id,
                                                  __u8 proto, __be16 src_port, __be16 dst_port) {
    struct frag4_cache_key key = {};
    frag4_cache_key_init(&key, src_addr, dst_addr, ip_id, proto);

    struct frag4_cache_value value = {
        .src_port = src_port,
        .dst_port = dst_port,
    };
    bpf_map_update_elem(&frag4_cache_lan, &key, &value, BPF_ANY);
}

static __always_inline void frag4_cache_lan_store_first(__be32 src_addr, __be32 dst_addr,
                                                        __be16 ip_id, __u8 proto, __be16 src_port,
                                                        __be16 dst_port, __u8 cacheable) {
    if (unlikely(cacheable))
        frag4_cache_lan_store(src_addr, dst_addr, ip_id, proto, src_port, dst_port);
}

static __always_inline int frag4_cache_lan_lookup(__be32 src_addr, __be32 dst_addr, __be16 ip_id,
                                                  __u8 proto, __be16 *src_port, __be16 *dst_port) {
    struct frag4_cache_key key = {};
    frag4_cache_key_init(&key, src_addr, dst_addr, ip_id, proto);

    struct frag4_cache_value *value = bpf_map_lookup_elem(&frag4_cache_lan, &key);
    if (!value) return 0;

    *src_port = value->src_port;
    *dst_port = value->dst_port;
    return 1;
}

#endif /* LAND_FRAG4_LAN_H */
