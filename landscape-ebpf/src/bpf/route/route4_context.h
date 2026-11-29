#ifndef __LD_ROUTE4_CONTEXT_H__
#define __LD_ROUTE4_CONTEXT_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "base/landscape.h"
#include "route/route_common.h"

struct route4_context {
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
    __be16 ip_id;
    u8 l4_protocol;
    u8 tos;
    u8 smac[6];
    u8 frag_flags;
    u8 _pad;
};

_Static_assert(sizeof(struct route4_context) == 24, "route4_context must be 24 bytes");

/* Pure-L3 reader for WAN ingress (WAN_PIN uses 2-tuple L1 cache only). */
static __always_inline int route4_read_l3_from_scan(struct __sk_buff *skb,
                                                    const struct route_view *view,
                                                    struct route4_context *context) {
    if (view->l3_protocol != LANDSCAPE_IPV4_TYPE) return TC_ACT_UNSPEC;

    __u32 l3_offset = view->l3_offset;
    if ((u64)l3_offset + sizeof(struct iphdr) > MAX_OFFSET) return TC_ACT_SHOT;

    char *data = skb_data(skb);
    char *data_end = skb_data_end(skb);
    struct iphdr *iph = (struct iphdr *)(data + l3_offset);
    if ((char *)(iph + 1) > data_end) {
        __u32 need = l3_offset + sizeof(struct iphdr);
        if (need > skb->len || bpf_skb_pull_data(skb, need) != 0) return TC_ACT_SHOT;
        data = skb_data(skb);
        data_end = skb_data_end(skb);
        iph = (struct iphdr *)(data + l3_offset);
        if ((char *)(iph + 1) > data_end) return TC_ACT_SHOT;
    }

    context->saddr = iph->saddr;
    context->daddr = iph->daddr;
    context->sport = 0;
    context->dport = 0;
    context->ip_id = 0;
    context->l4_protocol = 0;
    context->tos = iph->tos;
    context->frag_flags = 0;
    return TC_ACT_OK;
}

#endif /* __LD_ROUTE4_CONTEXT_H__ */
