// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef __LD_ROUTE_L4_COMMON_H__
#define __LD_ROUTE_L4_COMMON_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "frag/frag4_lan.h"
#include "frag/frag6_lan.h"
#include "route/route_l4_types.h"

__noinline int route4_frag_store_subprog(__u64 addr_pair, __u64 id_ports_proto) {
    __be32 saddr = (__be32)(addr_pair & 0xffffffffULL);
    __be32 daddr = (__be32)(addr_pair >> 32);
    __be16 ip_id = (__be16)(id_ports_proto & 0xffffULL);
    __be16 sport = (__be16)((id_ports_proto >> 16) & 0xffffULL);
    __be16 dport = (__be16)((id_ports_proto >> 32) & 0xffffULL);
    __u8 proto = (__u8)((id_ports_proto >> 48) & 0xffULL);
    frag4_cache_lan_store(saddr, daddr, ip_id, proto, sport, dport);
    return 0;
}

static __always_inline void route4_frag_cache_store_first(const struct route4_context *ctx) {
    if (unlikely(ctx->frag_flags & ROUTE_FRAG_TRACK_FIRST)) {
        __u64 pair = ((__u64)(__u32)ctx->saddr) | (((__u64)(__u32)ctx->daddr) << 32);
        __u64 meta = ((__u64)(__u16)ctx->ip_id) | (((__u64)(__u16)ctx->sport) << 16) |
                     (((__u64)(__u16)ctx->dport) << 32) | (((__u64)ctx->l4_protocol) << 48);
        (void)route4_frag_store_subprog(pair, meta);
    }
}

#endif /* __LD_ROUTE_L4_COMMON_H__ */
