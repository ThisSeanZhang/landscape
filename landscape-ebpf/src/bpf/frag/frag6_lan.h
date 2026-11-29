// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LAND_FRAG6_LAN_H
#define LAND_FRAG6_LAN_H

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "frag/frag6_types.h"

/* LAN -> WAN outbound IPv6 first-fragment metadata cache. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct frag6_cache_key);
    __type(value, struct frag6_cache_value);
} frag6_cache_lan SEC(".maps");

static __always_inline void frag6_cache_lan_store_key(const struct frag6_cache_key *key,
                                                      const struct frag6_cache_value *value) {
    bpf_map_update_elem(&frag6_cache_lan, key, value, BPF_ANY);
}

static __always_inline void frag6_cache_lan_store(const struct in6_addr *src_addr,
                                                  const struct in6_addr *dst_addr, __be32 frag_id,
                                                  __u8 proto, __u8 frag_next_header,
                                                  __be16 src_port, __be16 dst_port,
                                                  __u8 has_ports) {
    struct frag6_cache_key key = {};
    frag6_cache_key_init(&key, src_addr, dst_addr, frag_id);

    struct frag6_cache_value value = {};
    frag6_cache_value_init(&value, proto, frag_next_header, src_port, dst_port, has_ports);
    frag6_cache_lan_store_key(&key, &value);
}

static __always_inline void frag6_cache_lan_store_first(const struct ip6_scan_offsets *off,
                                                        const struct in6_addr *src_addr,
                                                        const struct in6_addr *dst_addr,
                                                        __be16 sport, __be16 dport) {
    if (unlikely(off->frag_code == LAND_FRAG_FIRST && off->ports_valid))
        frag6_cache_lan_store(src_addr, dst_addr, off->frag_id, off->l4_protocol,
                              off->frag_next_header, sport, dport, 1);
}

static __always_inline struct frag6_cache_value *
frag6_cache_lan_lookup_key(const struct frag6_cache_key *key, __u8 frag_next_header) {
    struct frag6_cache_value *value = bpf_map_lookup_elem(&frag6_cache_lan, key);
    if (!value || value->frag_next_header != frag_next_header) return 0;
    return value;
}

static __always_inline int frag6_cache_lan_lookup(const struct in6_addr *src_addr,
                                                  const struct in6_addr *dst_addr, __be32 frag_id,
                                                  __u8 frag_next_header,
                                                  struct frag6_cache_value *out) {
    struct frag6_cache_key key = {};
    frag6_cache_key_init(&key, src_addr, dst_addr, frag_id);

    struct frag6_cache_value *value = frag6_cache_lan_lookup_key(&key, frag_next_header);
    if (!value) return 0;

    *out = *value;
    return 1;
}

#endif /* LAND_FRAG6_LAN_H */
