// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef __LD_XDP_ROUTE_L4_H__
#define __LD_XDP_ROUTE_L4_H__

/* XDP outbound route L4 + LAN first-fragment cache reader. */
#include "route/route_l4_common.h"

__noinline __u64 route4_extract_l4_slow_xdp(struct xdp_md *ctx) {
    if (!ctx) return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);

    struct iphdr iph;
    if (bpf_xdp_load_bytes(ctx, sizeof(struct ethhdr), &iph, sizeof(iph)) != 0)
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
    if (iph.version != IPV4_VERSION) return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);

    __u32 ihl = (__u32)iph.ihl * 4U;
    __u32 ip_total = bpf_ntohs(iph.tot_len);
    if (ihl < IPV4_HDR_MIN_LEN || ihl > IPV4_HDR_MAX_LEN || ip_total < ihl)
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);

    __u32 l4_offset = sizeof(struct ethhdr) + ihl;
    __u8 proto = iph.protocol;
    __u16 frag_off = bpf_ntohs(iph.frag_off);

    if (ipv4_has_fragment_offset(frag_off)) {
        if (proto == IPV4_PROTO_TCP || proto == IPV4_PROTO_UDP || proto == IPV4_PROTO_ICMP) {
            __be16 sp = 0, dp = 0;
            if (frag4_cache_lan_lookup(iph.saddr, iph.daddr, iph.id, proto, &sp, &dp))
                return route_pack_l4_res(sp, dp, proto, 0);
            return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
        }
        return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
    }

    __u8 fflags = (frag_off & IPV4_FLAG_MF) ? ROUTE_FRAG_TRACK_FIRST : 0U;
    __u32 payload = ip_total - ihl;

    if (proto == IPV4_PROTO_TCP || proto == IPV4_PROTO_UDP) {
        __be16 ports[2];
        if (payload >= 4U && bpf_xdp_load_bytes(ctx, l4_offset, ports, sizeof(ports)) == 0)
            return route_pack_l4_res(ports[0], ports[1], proto, fflags);
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
    }

    if (proto == IPV4_PROTO_ICMP) {
        struct icmphdr icmp;
        if (payload < sizeof(icmp) || bpf_xdp_load_bytes(ctx, l4_offset, &icmp, sizeof(icmp)) != 0)
            return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
        if ((icmp.type == ICMP_ECHO_REQUEST || icmp.type == ICMP_ECHO_REPLY) &&
            icmp.code == ICMP_ECHO_CODE) {
            return route_pack_l4_res(icmp.un.echo.id, icmp.un.echo.id, IPV4_PROTO_ICMP, fflags);
        }
        if (!fflags && (icmp.type == ICMP_DEST_UNREACH || icmp.type == ICMP_TIME_EXCEEDED)) {
            __u32 icmp_len = ip_total - ihl;
            if (icmp_len >= ICMP_ERROR_HDR_LEN + sizeof(struct iphdr) &&
                icmp_len <= ICMP_ERROR_MAX_TOTAL_LEN &&
                bpf_xdp_load_bytes(ctx, l4_offset + ICMP_ERROR_HDR_LEN, &iph, sizeof(iph)) == 0 &&
                iph.version == IPV4_VERSION) {
                __u32 eihl = (__u32)iph.ihl * 4U;
                if (eihl >= IPV4_HDR_MIN_LEN && eihl <= IPV4_HDR_MAX_LEN &&
                    !ipv4_has_fragment_offset(bpf_ntohs(iph.frag_off)) &&
                    ICMP_ERROR_HDR_LEN + eihl + 8U <= icmp_len) {
                    __u32 el4_off = l4_offset + ICMP_ERROR_HDR_LEN + eihl;
                    if (iph.protocol == IPV4_PROTO_TCP || iph.protocol == IPV4_PROTO_UDP) {
                        __be16 ports[2];
                        if (bpf_xdp_load_bytes(ctx, el4_off, ports, sizeof(ports)) == 0)
                            return route_pack_l4_res(ports[1], ports[0], iph.protocol, 0);
                    } else if (iph.protocol == IPV4_PROTO_ICMP) {
                        if (bpf_xdp_load_bytes(ctx, el4_off, &icmp, sizeof(icmp)) == 0 &&
                            icmp.code == ICMP_ECHO_CODE &&
                            (icmp.type == ICMP_ECHO_REQUEST || icmp.type == ICMP_ECHO_REPLY))
                            return route_pack_l4_res(icmp.un.echo.id, icmp.un.echo.id,
                                                     IPV4_PROTO_ICMP, 0);
                    }
                }
            }
        }
        if (fflags) return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
        return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
    }

    return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
}

__noinline __u64 route6_extract_l4_slow_xdp(struct xdp_md *ctx) {
    if (!ctx) return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);

    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const __u32 l3_offset = sizeof(struct ethhdr);

    union {
        struct ip6_scan_offsets off;
        struct frag6_cache_key key;
    } u = {};
    __be32 frag_id = 0;
    __u8 frag_next = 0;
    __u32 packet_end = 0;
    if (ip6_scan_ext_linear(data, data_end, l3_offset, IP6_SCAN_MAX_EXT, &u.off, &frag_id,
                            &frag_next, &packet_end) < 0)
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
    __u32 pkt_len = (__u32)(data_end - data);
    if (packet_end > pkt_len || u.off.l4_offset > packet_end)
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);

    if (u.off.frag_code == LAND_FRAG_NON_INITIAL) {
        if (!route_ip6_frag_next_needs_cache(frag_next))
            return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
        if (bpf_xdp_load_bytes(ctx, l3_offset + 8U, &u.key, 32U) != 0)
            return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
        u.key.frag_id = frag_id;
        struct frag6_cache_value *val = frag6_cache_lan_lookup_key(&u.key, frag_next);
        if (val && (val->flags & NPTV6_FRAG_FLAG_HAS_PORTS))
            return route_pack_l4_res(val->src_port, val->dst_port, val->proto, 0);
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
    }

    __u8 fflags = (u.off.frag_code == LAND_FRAG_FIRST) ? ROUTE_FRAG_TRACK_FIRST : 0U;
    __u32 l4_off = u.off.l4_offset;
    __u32 payload = packet_end - l4_off;
    __u8 l4_proto = u.off.l4_protocol;

    if (l4_proto == IPV6_NH_TCP || l4_proto == IPV6_NH_UDP) {
        __be16 ports[2];
        if (payload >= 4U && bpf_xdp_load_bytes(ctx, l4_off, ports, sizeof(ports)) == 0)
            return route_pack_l4_res(ports[0], ports[1], l4_proto, fflags);
        return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
    }

    if (l4_proto == IPV6_NH_ICMPV6) {
        struct icmp6hdr icmp;
        if (payload < sizeof(icmp) || bpf_xdp_load_bytes(ctx, l4_off, &icmp, sizeof(icmp)) != 0)
            return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
        if (icmp.icmp6_type == ICMPV6_ECHO_REQUEST || icmp.icmp6_type == ICMPV6_ECHO_REPLY) {
            __be16 id = icmp.icmp6_dataun.u_echo.identifier;
            return route_pack_l4_res(id, id, IPV6_NH_ICMPV6, fflags);
        }
        if (!fflags &&
            (icmp.icmp6_type == ICMPV6_DEST_UNREACH || icmp.icmp6_type == ICMPV6_PKT_TOOBIG ||
             icmp.icmp6_type == ICMPV6_TIME_EXCEED || icmp.icmp6_type == ICMPV6_PARAMPROB)) {
            if (l4_off + sizeof(struct icmp6hdr) + IPV6_HDR_LEN <= packet_end &&
                packet_end - l4_off <= ICMP6_ERROR_MAX_TOTAL_LEN) {
                __u32 inner_l3 = l4_off + sizeof(struct icmp6hdr);
                if (ip6_scan_ext_linear(data, data_end, inner_l3, IP6_SCAN_MAX_EXT, &u.off,
                                        &frag_id, &frag_next, NULL) == 0 &&
                    u.off.frag_code != LAND_FRAG_NON_INITIAL &&
                    u.off.l4_offset + 8U <= packet_end) {
                    if (u.off.l4_protocol == IPV6_NH_TCP || u.off.l4_protocol == IPV6_NH_UDP) {
                        __be16 ports[2];
                        if (bpf_xdp_load_bytes(ctx, u.off.l4_offset, ports, sizeof(ports)) == 0)
                            return route_pack_l4_res(ports[1], ports[0], u.off.l4_protocol, 0);
                    } else if (u.off.l4_protocol == IPV6_NH_ICMPV6) {
                        if (bpf_xdp_load_bytes(ctx, u.off.l4_offset, &icmp, sizeof(icmp)) == 0 &&
                            (icmp.icmp6_type == ICMPV6_ECHO_REQUEST ||
                             icmp.icmp6_type == ICMPV6_ECHO_REPLY))
                            return route_pack_l4_res(icmp.icmp6_dataun.u_echo.identifier,
                                                     icmp.icmp6_dataun.u_echo.identifier,
                                                     IPV6_NH_ICMPV6, 0);
                    }
                }
            }
        }
        if (fflags) return route_pack_l4_res(0, 0, 0, ROUTE_FRAG_MISS);
        return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
    }

    __u8 portless_ff =
        (fflags && route_ip6_frag_next_needs_cache(frag_next)) ? ROUTE_FRAG_TRACK_FIRST : 0U;
    return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, portless_ff);
}

__noinline int route6_frag_store_subprog_xdp(struct xdp_md *ctx, __u64 ports_proto) {
    if (!ctx) return 0;

    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const __u32 l3_offset = sizeof(struct ethhdr);

    struct ip6_scan_offsets off = {};
    __be32 frag_id = 0;
    __u8 frag_next = 0;
    __u32 packet_end = 0;
    if (ip6_scan_ext_linear(data, data_end, l3_offset, IP6_SCAN_MAX_EXT, &off, &frag_id, &frag_next,
                            &packet_end) < 0)
        return 0;
    if (off.frag_code != LAND_FRAG_FIRST) return 0;

    struct frag6_cache_key key = {};
    if (bpf_xdp_load_bytes(ctx, l3_offset + 8U, &key, 32U) != 0) return 0;
    key.frag_id = frag_id;

    __u8 proto = (__u8)((ports_proto >> 32) & 0xffULL);
    struct frag6_cache_value val = {};
    frag6_cache_value_init(&val, proto, frag_next, (__be16)(ports_proto & 0xffffULL),
                           (__be16)((ports_proto >> 16) & 0xffffULL), 1);
    frag6_cache_lan_store_key(&key, &val);
    return 0;
}

static __always_inline void route6_frag_cache_store_first_xdp(struct xdp_md *ctx_xdp,
                                                              const struct route6_context *ctx) {
    if (unlikely(ctx->frag_flags & ROUTE_FRAG_TRACK_FIRST)) {
        __u64 pp = ((__u64)(__u16)ctx->sport) | (((__u64)(__u16)ctx->dport) << 16) |
                   (((__u64)ctx->l4_protocol) << 32);
        (void)route6_frag_store_subprog_xdp(ctx_xdp, pp);
    }
}

static __always_inline int xdp_read_ipv4_outbound(struct xdp_md *ctx,
                                                  struct route4_context *context) {
    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const struct ethhdr *eth = (const struct ethhdr *)data;

    if ((const char *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != ETH_IPV4) return XDP_PASS;

    const struct iphdr *iph = (const struct iphdr *)(eth + 1);
    if ((const char *)(iph + 1) > data_end) return XDP_DROP;

    context->saddr = iph->saddr;
    context->daddr = iph->daddr;
    context->sport = 0;
    context->dport = 0;
    context->ip_id = iph->id;
    context->l4_protocol = 0;
    context->tos = iph->tos;
    context->frag_flags = 0;

    __u8 proto = iph->protocol;
    __u16 frag_off = bpf_ntohs(iph->frag_off);
    __u32 ip_total = bpf_ntohs(iph->tot_len);

    if (likely(iph->version == IPV4_VERSION && iph->ihl == 5U && !ipv4_has_fragment(frag_off) &&
               (proto == IPV4_PROTO_TCP || proto == IPV4_PROTO_UDP))) {
        if (likely(ip_total >= sizeof(struct iphdr) + 4U)) {
            const char *l4 = (const char *)(iph + 1);
            if (likely(l4 + 4 <= data_end)) {
                __be16 ports[2];
                __builtin_memcpy(ports, l4, sizeof(ports));
                context->sport = ports[0];
                context->dport = ports[1];
                context->l4_protocol = proto;
                return 0;
            }
        } else {
            context->frag_flags = ROUTE_FRAG_MISS;
            return 0;
        }
    }

    __u64 res = route4_extract_l4_slow_xdp(ctx);
    context->sport = (__be16)(res & 0xffffULL);
    context->dport = (__be16)((res >> 16) & 0xffffULL);
    context->l4_protocol = (__u8)((res >> 32) & 0xffULL);
    context->frag_flags = (__u8)((res >> 40) & 0xffULL);
    return 0;
}

static __always_inline int xdp_read_ipv6_outbound(struct xdp_md *ctx,
                                                  struct route6_context *context) {
    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const struct ethhdr *eth = (const struct ethhdr *)data;

    if ((const char *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != ETH_IPV6) return XDP_PASS;

    const struct ipv6hdr *ip6h = (const struct ipv6hdr *)(eth + 1);
    if ((const char *)(ip6h + 1) > data_end) return XDP_DROP;

    COPY_ADDR_FROM(context->saddr.in6_u.u6_addr32, ip6h->saddr.in6_u.u6_addr32);
    COPY_ADDR_FROM(context->daddr.in6_u.u6_addr32, ip6h->daddr.in6_u.u6_addr32);
    context->sport = 0;
    context->dport = 0;
    context->l4_protocol = 0;
    context->tos = 0;
    context->frag_flags = 0;

    __u8 nh = ip6h->nexthdr;
    __u16 plen = bpf_ntohs(ip6h->payload_len);

    if (likely(nh == IPV6_NH_TCP || nh == IPV6_NH_UDP)) {
        if (likely(plen >= 4U)) {
            const char *l4 = (const char *)(ip6h + 1);
            if (likely(l4 + 4 <= data_end)) {
                __be16 ports[2];
                __builtin_memcpy(ports, l4, sizeof(ports));
                context->sport = ports[0];
                context->dport = ports[1];
                context->l4_protocol = nh;
                return 0;
            }
        } else {
            context->frag_flags = ROUTE_FRAG_MISS;
            return 0;
        }
    }

    __u64 res = route6_extract_l4_slow_xdp(ctx);
    context->sport = (__be16)(res & 0xffffULL);
    context->dport = (__be16)((res >> 16) & 0xffffULL);
    context->l4_protocol = (__u8)((res >> 32) & 0xffULL);
    context->frag_flags = (__u8)((res >> 40) & 0xffULL);
    return 0;
}

#endif /* __LD_XDP_ROUTE_L4_H__ */
