#ifndef __LD_LAN_MEMBER_H__
#define __LD_LAN_MEMBER_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "base/landscape.h"

#define LAN_MEMBER_MAX_TAGGED 8
#define LAN_MEMBER_VID_MASK 0x0fff
#define LAN_MEMBER_8021AD 0x88a8

struct lan_member_context {
    u32 svi_ifindex;
    u16 lan_vid;  // zero selects a direct L3 interface
    u8 gateway_mac[6];
};

struct lan_member_config {
    struct lan_member_context native;
    struct lan_member_context tagged[LAN_MEMBER_MAX_TAGGED];
};

// Fixed at load time for each TC and XDP program. Native-only interfaces
// still distinguish priority tags from traffic for other VLANs.
const volatile bool has_tagged = false;

static __always_inline const volatile struct lan_member_context *
lan_member_lookup(const volatile struct lan_member_config *config, u16 wire_vid) {
    if (wire_vid == 0) return config->native.svi_ifindex ? &config->native : NULL;
    if (!has_tagged) return NULL;
#pragma unroll
    for (int i = 0; i < LAN_MEMBER_MAX_TAGGED; i++) {
        if (config->tagged[i].lan_vid == wire_vid) return &config->tagged[i];
    }
    return NULL;
}

struct lan_member_frame {
    __be16 proto;
    u8 l3_offset;
    bool tagged;
    bool tagged_member;
};

// Only single 802.1Q tags are supported. Keep the frame and skb metadata intact.
// A priority tag (VID zero) uses the native LAN, just like an untagged frame.
static __always_inline const volatile struct lan_member_context *
lan_gateway(const struct ethhdr *eth, void *end, bool stripped, u16 tci,
            const volatile struct lan_member_config *config, struct lan_member_frame *frame) {
    if ((void *)(eth + 1) > end) return NULL;

    u16 vid = 0;
    frame->l3_offset = sizeof(*eth);
    frame->tagged = stripped;
    __be16 proto = eth->h_proto;
    if (stripped) {
        vid = tci & LAN_MEMBER_VID_MASK;
    } else if (proto == bpf_htons(ETH_P_8021Q)) {
        const struct vlan_hdr *tag = (void *)(eth + 1);
        if ((void *)(tag + 1) > end) return NULL;
        vid = bpf_ntohs(tag->h_vlan_TCI) & LAN_MEMBER_VID_MASK;
        frame->l3_offset += sizeof(*tag);
        frame->tagged = true;
        proto = tag->h_vlan_encapsulated_proto;
    }
    if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(LAN_MEMBER_8021AD)) return NULL;

    const volatile struct lan_member_context *ctx = lan_member_lookup(config, vid);
    if (!ctx) return NULL;
#pragma unroll
    for (int i = 0; i < 6; i++) {
        if (eth->h_dest[i] != ctx->gateway_mac[i]) return NULL;
    }
    frame->proto = proto;
    frame->tagged_member = vid != 0;
    return ctx;
}

static __always_inline const volatile struct lan_member_context *
lan_member_gateway(struct __sk_buff *skb, const volatile struct lan_member_config *config,
                   struct lan_member_frame *frame) {
    if (skb->vlan_present && skb->vlan_proto != bpf_htons(ETH_P_8021Q)) return NULL;
    return lan_gateway((void *)(long)skb->data, (void *)(long)skb->data_end, skb->vlan_present,
                       skb->vlan_tci, config, frame);
}

#endif
