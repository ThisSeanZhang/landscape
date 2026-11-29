// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef __LD_TC_WAN_ROUTE_L4_H__
#define __LD_TC_WAN_ROUTE_L4_H__

/* Stateless TC WAN-ingress L4 extractor for `INGRESS_STATIC_MARK` (`WAN_PIN`).
 *
 * Normal WAN-ingress traffic (>99.9%) never invokes these helpers. Only packets
 * stamped with `INGRESS_STATIC_MARK` extract `(sport, dport, l4_protocol)` to
 * populate the reverse 5-tuple `WAN_PIN` slot in `L2`. Non-initial fragments of
 * port-bearing protocols return `proto = 0` (no-op on `WAN_PIN` refresh because
 * Fragment 1 already populated the 300s `L2` `WAN_PIN` entry in NAT + route).
 */
#include "route/route_l4_types.h"

__noinline __u64 wan4_extract_l4_slow_tc(struct __sk_buff *skb, __u64 l3_off_raw) {
    if (!skb || l3_off_raw > 64ULL) return route_pack_l4_res(0, 0, 0, 0);
    __u32 l3_offset = (__u32)(l3_off_raw & 0x7fULL);

    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, l3_offset, &iph, sizeof(iph)) != 0)
        return route_pack_l4_res(0, 0, 0, 0);
    if (iph.version != IPV4_VERSION) return route_pack_l4_res(0, 0, 0, 0);

    __u32 ihl = (__u32)iph.ihl * 4U;
    __u32 ip_total = bpf_ntohs(iph.tot_len);
    if (ihl < IPV4_HDR_MIN_LEN || ihl > IPV4_HDR_MAX_LEN || ip_total < ihl)
        return route_pack_l4_res(0, 0, 0, 0);

    __u32 l4_offset = l3_offset + ihl;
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
        if (payload >= 4U && bpf_skb_load_bytes(skb, l4_offset, ports, sizeof(ports)) == 0)
            return route_pack_l4_res(ports[0], ports[1], proto, 0);
        return route_pack_l4_res(0, 0, 0, 0);
    }

    if (proto == IPV4_PROTO_ICMP) {
        struct icmphdr icmp;
        if (payload < sizeof(icmp) || bpf_skb_load_bytes(skb, l4_offset, &icmp, sizeof(icmp)) != 0)
            return route_pack_l4_res(0, 0, 0, 0);
        if ((icmp.type == ICMP_ECHO_REQUEST || icmp.type == ICMP_ECHO_REPLY) &&
            icmp.code == ICMP_ECHO_CODE) {
            return route_pack_l4_res(icmp.un.echo.id, icmp.un.echo.id, IPV4_PROTO_ICMP, 0);
        }
        if (!(frag_off & IPV4_FLAG_MF) &&
            (icmp.type == ICMP_DEST_UNREACH || icmp.type == ICMP_TIME_EXCEEDED)) {
            if (payload >= ICMP_ERROR_HDR_LEN + sizeof(struct iphdr) &&
                payload <= ICMP_ERROR_MAX_TOTAL_LEN &&
                bpf_skb_load_bytes(skb, l4_offset + ICMP_ERROR_HDR_LEN, &iph, sizeof(iph)) == 0 &&
                iph.version == IPV4_VERSION) {
                __u32 eihl = (__u32)iph.ihl * 4U;
                if (eihl >= IPV4_HDR_MIN_LEN && eihl <= IPV4_HDR_MAX_LEN &&
                    !ipv4_has_fragment_offset(bpf_ntohs(iph.frag_off)) &&
                    ICMP_ERROR_HDR_LEN + eihl + 8U <= payload) {
                    __u32 el4_off = l4_offset + ICMP_ERROR_HDR_LEN + eihl;
                    if (iph.protocol == IPV4_PROTO_TCP || iph.protocol == IPV4_PROTO_UDP) {
                        __be16 ports[2];
                        if (bpf_skb_load_bytes(skb, el4_off, ports, sizeof(ports)) == 0)
                            return route_pack_l4_res(ports[1], ports[0], iph.protocol, 0);
                    } else if (iph.protocol == IPV4_PROTO_ICMP) {
                        if (bpf_skb_load_bytes(skb, el4_off, &icmp, sizeof(icmp)) == 0 &&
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

__noinline __u64 wan6_extract_l4_slow_tc(struct __sk_buff *skb, __u64 l3_off_raw) {
    if (!skb) return route_pack_l4_res(0, 0, 0, 0);
    __u32 l3_offset;
    if (l3_off_raw == 0ULL)
        l3_offset = 0U;
    else if (l3_off_raw == sizeof(struct ethhdr))
        l3_offset = sizeof(struct ethhdr);
    else
        return route_pack_l4_res(0, 0, 0, 0);

    struct ip6_scan_offsets off = {};
    __be32 frag_id = 0;
    __u8 frag_next = 0;
    __u32 packet_end = 0;
    if (ip6_scan_ext(skb, l3_offset, IP6_SCAN_MAX_EXT, &off, &frag_id, &frag_next, &packet_end) < 0)
        return route_pack_l4_res(0, 0, 0, 0);
    if (packet_end > skb->len || off.l4_offset > packet_end) return route_pack_l4_res(0, 0, 0, 0);

    if (off.frag_code == LAND_FRAG_NON_INITIAL) {
        if (!route_ip6_frag_next_needs_cache(frag_next))
            return route_pack_l4_res(0, 0, ROUTE_L4_PROTO_PORTLESS, 0);
        return route_pack_l4_res(0, 0, 0, 0);
    }

    __u32 l4_off = off.l4_offset;
    __u32 payload = packet_end - l4_off;
    __u8 l4_proto = off.l4_protocol;
    if (l4_off > MAX_OFFSET) return route_pack_l4_res(0, 0, 0, 0);

    if (l4_proto == IPV6_NH_TCP || l4_proto == IPV6_NH_UDP) {
        __be16 ports[2];
        if (payload >= 4U && bpf_skb_load_bytes(skb, l4_off, ports, sizeof(ports)) == 0)
            return route_pack_l4_res(ports[0], ports[1], l4_proto, 0);
        return route_pack_l4_res(0, 0, 0, 0);
    }

    if (l4_proto == IPV6_NH_ICMPV6) {
        struct icmp6hdr icmp;
        if (payload < sizeof(icmp) || bpf_skb_load_bytes(skb, l4_off, &icmp, sizeof(icmp)) != 0)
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
                if (ip6_scan_ext(skb, inner_l3, IP6_SCAN_MAX_EXT, &off, &frag_id, &frag_next,
                                 NULL) == 0 &&
                    off.frag_code != LAND_FRAG_NON_INITIAL && off.l4_offset + 8U <= packet_end) {
                    if (off.l4_protocol == IPV6_NH_TCP || off.l4_protocol == IPV6_NH_UDP) {
                        __be16 ports[2];
                        if (bpf_skb_load_bytes(skb, off.l4_offset, ports, sizeof(ports)) == 0)
                            return route_pack_l4_res(ports[1], ports[0], off.l4_protocol, 0);
                    } else if (off.l4_protocol == IPV6_NH_ICMPV6) {
                        if (bpf_skb_load_bytes(skb, off.l4_offset, &icmp, sizeof(icmp)) == 0 &&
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

static __always_inline void tc_wan_fill_l4_v4(struct __sk_buff *skb, __u32 l3_offset,
                                              struct route4_context *ctx) {
    if ((u64)l3_offset + sizeof(struct iphdr) + 4U <= MAX_OFFSET) {
        char *data = skb_data(skb);
        char *data_end = skb_data_end(skb);
        struct iphdr *iph = (struct iphdr *)(data + l3_offset);
        if (likely((char *)(iph + 1) + 4 <= data_end && iph->version == IPV4_VERSION &&
                   iph->ihl == 5U && !ipv4_has_fragment(bpf_ntohs(iph->frag_off)) &&
                   (iph->protocol == IPV4_PROTO_TCP || iph->protocol == IPV4_PROTO_UDP) &&
                   bpf_ntohs(iph->tot_len) >= sizeof(struct iphdr) + 4U)) {
            __be16 ports[2];
            __builtin_memcpy(ports, iph + 1, sizeof(ports));
            ctx->sport = ports[0];
            ctx->dport = ports[1];
            ctx->l4_protocol = iph->protocol;
            return;
        }
    }
    __u64 res = wan4_extract_l4_slow_tc(skb, (__u64)l3_offset);
    ctx->sport = (__be16)(res & 0xffffULL);
    ctx->dport = (__be16)((res >> 16) & 0xffffULL);
    ctx->l4_protocol = (__u8)((res >> 32) & 0xffULL);
}

static __always_inline void tc_wan_fill_l4_v6(struct __sk_buff *skb, __u32 l3_offset,
                                              struct route6_context *ctx) {
    if ((u64)l3_offset + sizeof(struct ipv6hdr) + 4U <= MAX_OFFSET) {
        char *data = skb_data(skb);
        char *data_end = skb_data_end(skb);
        struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
        if (likely((char *)(ip6h + 1) + 4 <= data_end &&
                   (ip6h->nexthdr == IPV6_NH_TCP || ip6h->nexthdr == IPV6_NH_UDP) &&
                   bpf_ntohs(ip6h->payload_len) >= 4U)) {
            __be16 ports[2];
            __builtin_memcpy(ports, ip6h + 1, sizeof(ports));
            ctx->sport = ports[0];
            ctx->dport = ports[1];
            ctx->l4_protocol = ip6h->nexthdr;
            return;
        }
    }
    __u64 res = wan6_extract_l4_slow_tc(skb, (__u64)l3_offset);
    ctx->sport = (__be16)(res & 0xffffULL);
    ctx->dport = (__be16)((res >> 16) & 0xffffULL);
    ctx->l4_protocol = (__u8)((res >> 32) & 0xffULL);
}

#endif /* __LD_TC_WAN_ROUTE_L4_H__ */
