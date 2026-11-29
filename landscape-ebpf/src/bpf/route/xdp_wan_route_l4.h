// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef __LD_XDP_WAN_ROUTE_L4_H__
#define __LD_XDP_WAN_ROUTE_L4_H__

/* Stateless XDP WAN-ingress L4 extractor for `INGRESS_STATIC_MARK` (`WAN_PIN`). */
#include "route/route_l4_types.h"

__noinline __u64 wan4_extract_l4_slow_xdp(struct xdp_md *ctx) {
    if (!ctx) return route_pack_l4_res(0, 0, 0, 0);

    struct iphdr iph;
    if (bpf_xdp_load_bytes(ctx, sizeof(struct ethhdr), &iph, sizeof(iph)) != 0)
        return route_pack_l4_res(0, 0, 0, 0);
    if (iph.version != IPV4_VERSION) return route_pack_l4_res(0, 0, 0, 0);

    __u32 ihl = (__u32)iph.ihl * 4U;
    __u32 ip_total = bpf_ntohs(iph.tot_len);
    if (ihl < IPV4_HDR_MIN_LEN || ihl > IPV4_HDR_MAX_LEN || ip_total < ihl)
        return route_pack_l4_res(0, 0, 0, 0);

    __u32 l4_offset = sizeof(struct ethhdr) + ihl;
    __u8 proto = iph.protocol;
    __u16 frag_off = bpf_ntohs(iph.frag_off);

    if (ipv4_has_fragment_offset(frag_off)) {
        if (proto == IPV4_PROTO_TCP || proto == IPV4_PROTO_UDP || proto == IPV4_PROTO_ICMP)
            return route_pack_l4_res(0, 0, 0, 0);
        return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
    }

    __u32 payload = ip_total - ihl;
    if (proto == IPV4_PROTO_TCP || proto == IPV4_PROTO_UDP) {
        __be16 ports[2];
        if (payload >= 4U && bpf_xdp_load_bytes(ctx, l4_offset, ports, sizeof(ports)) == 0)
            return route_pack_l4_res(ports[0], ports[1], proto, 0);
        return route_pack_l4_res(0, 0, 0, 0);
    }

    if (proto == IPV4_PROTO_ICMP) {
        struct icmphdr icmp;
        if (payload < sizeof(icmp) || bpf_xdp_load_bytes(ctx, l4_offset, &icmp, sizeof(icmp)) != 0)
            return route_pack_l4_res(0, 0, 0, 0);
        if ((icmp.type == ICMP_ECHO_REQUEST || icmp.type == ICMP_ECHO_REPLY) &&
            icmp.code == ICMP_ECHO_CODE) {
            return route_pack_l4_res(icmp.un.echo.id, icmp.un.echo.id, IPV4_PROTO_ICMP, 0);
        }
        if (!(frag_off & IPV4_FLAG_MF) &&
            (icmp.type == ICMP_DEST_UNREACH || icmp.type == ICMP_TIME_EXCEEDED)) {
            if (payload >= ICMP_ERROR_HDR_LEN + sizeof(struct iphdr) &&
                payload <= ICMP_ERROR_MAX_TOTAL_LEN &&
                bpf_xdp_load_bytes(ctx, l4_offset + ICMP_ERROR_HDR_LEN, &iph, sizeof(iph)) == 0 &&
                iph.version == IPV4_VERSION) {
                __u32 eihl = (__u32)iph.ihl * 4U;
                if (eihl >= IPV4_HDR_MIN_LEN && eihl <= IPV4_HDR_MAX_LEN &&
                    !ipv4_has_fragment_offset(bpf_ntohs(iph.frag_off)) &&
                    ICMP_ERROR_HDR_LEN + eihl + 8U <= payload) {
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
        if (frag_off & IPV4_FLAG_MF) return route_pack_l4_res(0, 0, 0, 0);
        return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
    }

    return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
}

__noinline __u64 wan6_extract_l4_slow_xdp(struct xdp_md *ctx) {
    if (!ctx) return route_pack_l4_res(0, 0, 0, 0);

    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const __u32 l3_offset = sizeof(struct ethhdr);

    struct ip6_scan_offsets off = {};
    __be32 frag_id = 0;
    __u8 frag_next = 0;
    __u32 packet_end = 0;
    if (ip6_scan_ext_linear(data, data_end, l3_offset, IP6_SCAN_MAX_EXT, &off, &frag_id, &frag_next,
                            &packet_end) < 0)
        return route_pack_l4_res(0, 0, 0, 0);
    __u32 pkt_len = (__u32)(data_end - data);
    if (packet_end > pkt_len || off.l4_offset > packet_end) return route_pack_l4_res(0, 0, 0, 0);

    if (off.frag_code == LAND_FRAG_NON_INITIAL) {
        if (!route_ip6_frag_next_needs_cache(frag_next))
            return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
        return route_pack_l4_res(0, 0, 0, 0);
    }

    __u32 l4_off = off.l4_offset;
    __u32 payload = packet_end - l4_off;
    __u8 l4_proto = off.l4_protocol;

    if (l4_proto == IPV6_NH_TCP || l4_proto == IPV6_NH_UDP) {
        __be16 ports[2];
        if (payload >= 4U && bpf_xdp_load_bytes(ctx, l4_off, ports, sizeof(ports)) == 0)
            return route_pack_l4_res(ports[0], ports[1], l4_proto, 0);
        return route_pack_l4_res(0, 0, 0, 0);
    }

    if (l4_proto == IPV6_NH_ICMPV6) {
        struct icmp6hdr icmp;
        if (payload < sizeof(icmp) || bpf_xdp_load_bytes(ctx, l4_off, &icmp, sizeof(icmp)) != 0)
            return route_pack_l4_res(0, 0, 0, 0);
        if (icmp.icmp6_type == ICMPV6_ECHO_REQUEST || icmp.icmp6_type == ICMPV6_ECHO_REPLY) {
            __be16 id = icmp.icmp6_dataun.u_echo.identifier;
            return route_pack_l4_res(id, id, IPV6_NH_ICMPV6, 0);
        }
        if (off.frag_code != LAND_FRAG_FIRST &&
            (icmp.icmp6_type == ICMPV6_DEST_UNREACH || icmp.icmp6_type == ICMPV6_PKT_TOOBIG ||
             icmp.icmp6_type == ICMPV6_TIME_EXCEED || icmp.icmp6_type == ICMPV6_PARAMPROB)) {
            if (l4_off + sizeof(struct icmp6hdr) + IPV6_HDR_LEN <= packet_end &&
                packet_end - l4_off <= ICMP6_ERROR_MAX_TOTAL_LEN) {
                __u32 inner_l3 = l4_off + sizeof(struct icmp6hdr);
                if (ip6_scan_ext_linear(data, data_end, inner_l3, IP6_SCAN_MAX_EXT, &off, &frag_id,
                                        &frag_next, NULL) == 0 &&
                    off.frag_code != LAND_FRAG_NON_INITIAL && off.l4_offset + 8U <= packet_end) {
                    if (off.l4_protocol == IPV6_NH_TCP || off.l4_protocol == IPV6_NH_UDP) {
                        __be16 ports[2];
                        if (bpf_xdp_load_bytes(ctx, off.l4_offset, ports, sizeof(ports)) == 0)
                            return route_pack_l4_res(ports[1], ports[0], off.l4_protocol, 0);
                    } else if (off.l4_protocol == IPV6_NH_ICMPV6) {
                        if (bpf_xdp_load_bytes(ctx, off.l4_offset, &icmp, sizeof(icmp)) == 0 &&
                            (icmp.icmp6_type == ICMPV6_ECHO_REQUEST ||
                             icmp.icmp6_type == ICMPV6_ECHO_REPLY))
                            return route_pack_l4_res(icmp.icmp6_dataun.u_echo.identifier,
                                                     icmp.icmp6_dataun.u_echo.identifier,
                                                     IPV6_NH_ICMPV6, 0);
                    }
                }
            }
        }
        if (off.frag_code == LAND_FRAG_FIRST) return route_pack_l4_res(0, 0, 0, 0);
        return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
    }

    return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
}

static __always_inline void xdp_wan_fill_l4_v4(struct xdp_md *ctx, struct route4_context *context) {
    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const struct ethhdr *eth = (const struct ethhdr *)data;
    if (likely((const char *)(eth + 1) <= data_end)) {
        const struct iphdr *iph = (const struct iphdr *)(eth + 1);
        if (likely((const char *)(iph + 1) + 4 <= data_end && iph->version == IPV4_VERSION &&
                   iph->ihl == 5U && !ipv4_has_fragment(bpf_ntohs(iph->frag_off)) &&
                   (iph->protocol == IPV4_PROTO_TCP || iph->protocol == IPV4_PROTO_UDP) &&
                   bpf_ntohs(iph->tot_len) >= sizeof(struct iphdr) + 4U)) {
            __be16 ports[2];
            __builtin_memcpy(ports, iph + 1, sizeof(ports));
            context->sport = ports[0];
            context->dport = ports[1];
            context->l4_protocol = iph->protocol;
            return;
        }
    }
    __u64 res = wan4_extract_l4_slow_xdp(ctx);
    context->sport = (__be16)(res & 0xffffULL);
    context->dport = (__be16)((res >> 16) & 0xffffULL);
    context->l4_protocol = (__u8)((res >> 32) & 0xffULL);
}

static __always_inline void xdp_wan_fill_l4_v6(struct xdp_md *ctx, struct route6_context *context) {
    const char *data = (const char *)(long)ctx->data;
    const char *data_end = (const char *)(long)ctx->data_end;
    const struct ethhdr *eth = (const struct ethhdr *)data;
    if (likely((const char *)(eth + 1) <= data_end)) {
        const struct ipv6hdr *ip6h = (const struct ipv6hdr *)(eth + 1);
        if (likely((const char *)(ip6h + 1) + 4 <= data_end &&
                   (ip6h->nexthdr == IPV6_NH_TCP || ip6h->nexthdr == IPV6_NH_UDP) &&
                   bpf_ntohs(ip6h->payload_len) >= 4U)) {
            __be16 ports[2];
            __builtin_memcpy(ports, ip6h + 1, sizeof(ports));
            context->sport = ports[0];
            context->dport = ports[1];
            context->l4_protocol = ip6h->nexthdr;
            return;
        }
    }
    __u64 res = wan6_extract_l4_slow_xdp(ctx);
    context->sport = (__be16)(res & 0xffffULL);
    context->dport = (__be16)((res >> 16) & 0xffffULL);
    context->l4_protocol = (__u8)((res >> 32) & 0xffULL);
}

#endif /* __LD_XDP_WAN_ROUTE_L4_H__ */
