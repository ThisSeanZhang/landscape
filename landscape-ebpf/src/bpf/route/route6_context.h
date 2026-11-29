#ifndef __LD_ROUTE6_CONTEXT_H__
#define __LD_ROUTE6_CONTEXT_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "base/landscape.h"
#include "route/route_common.h"

struct route6_context {
    struct in6_addr saddr;
    struct in6_addr daddr;
    __be16 sport;
    __be16 dport;
    u8 l4_protocol;
    u8 tos;
    u8 smac[6];
    u8 frag_flags;
    u8 _pad[3];
};

_Static_assert(sizeof(struct route6_context) == 48, "route6_context must be 48 bytes");

/* Pure-L3 reader for WAN ingress (WAN_PIN uses 2-tuple L1 cache only). */
static __always_inline int route6_read_l3_from_scan(struct __sk_buff *skb,
                                                    const struct route_view *view,
                                                    struct route6_context *context) {
    if (view->l3_protocol != LANDSCAPE_IPV6_TYPE) return TC_ACT_UNSPEC;

    __u32 l3_offset = view->l3_offset;
    if ((u64)l3_offset + sizeof(struct ipv6hdr) > MAX_OFFSET) return TC_ACT_SHOT;

    char *data = skb_data(skb);
    char *data_end = skb_data_end(skb);
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((char *)(ip6h + 1) > data_end) {
        __u32 need = l3_offset + sizeof(struct ipv6hdr);
        if (need > skb->len || bpf_skb_pull_data(skb, need) != 0) return TC_ACT_SHOT;
        data = skb_data(skb);
        data_end = skb_data_end(skb);
        ip6h = (struct ipv6hdr *)(data + l3_offset);
        if ((char *)(ip6h + 1) > data_end) return TC_ACT_SHOT;
    }

    COPY_ADDR_FROM(context->saddr.in6_u.u6_addr32, ip6h->saddr.in6_u.u6_addr32);
    COPY_ADDR_FROM(context->daddr.in6_u.u6_addr32, ip6h->daddr.in6_u.u6_addr32);
    context->sport = 0;
    context->dport = 0;
    context->l4_protocol = 0;
    context->tos = 0;
    context->frag_flags = 0;
    return TC_ACT_OK;
}

#endif /* __LD_ROUTE6_CONTEXT_H__ */
