#ifndef __LD_CHAIN_VLAN_ENCAP_H__
#define __LD_CHAIN_VLAN_ENCAP_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* Per-link VLAN encapsulation parameters configured via `.rodata` before load.
 *   layers == 0: untagged (compiled away completely)
 *   layers == 1: single 802.1Q tag (outer_tpid = 0x8100, outer_tci)
 *   layers == 2: QinQ (outer_tpid = 0x88a8/0x8100, outer_tci + 0x8100, inner_tci)
 */
struct vlan_egress_cfg {
    u8 layers;
    u8 pad;
    __be16 outer_tpid;
    __be16 outer_tci;
    __be16 inner_tci;
};

static __always_inline int xdp_vlan_encap(struct xdp_md *ctx, const struct vlan_egress_cfg *cfg) {
    if (cfg->layers == 0) {
        return 0;
    }

    int push_len = cfg->layers == 2 ? 8 : 4;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return -1;
    }

    u8 mac_pair[12];
    __builtin_memcpy(mac_pair, eth->h_dest, sizeof(mac_pair));

    if (bpf_xdp_adjust_head(ctx, -push_len) != 0) {
        return -1;
    }

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (data + 12 + push_len > data_end) {
        return -1;
    }

    __builtin_memcpy(data, mac_pair, sizeof(mac_pair));

    if (cfg->layers == 1) {
        __be16 *tpid = data + 12;
        __be16 *tci = data + 14;
        *tpid = cfg->outer_tpid;
        *tci = cfg->outer_tci;
    } else {
        __be16 *outer_tpid = data + 12;
        __be16 *outer_tci = data + 14;
        __be16 *inner_tpid = data + 16;
        __be16 *inner_tci = data + 18;
        *outer_tpid = cfg->outer_tpid;
        *outer_tci = cfg->outer_tci;
        *inner_tpid = bpf_htons(0x8100);
        *inner_tci = cfg->inner_tci;
    }
    return 0;
}

static __always_inline int tc_vlan_encap(struct __sk_buff *skb, const struct vlan_egress_cfg *cfg) {
    if (cfg->layers == 0) {
        return 0;
    }
    if (cfg->layers == 2) {
        if (bpf_skb_vlan_push(skb, bpf_htons(0x8100), bpf_ntohs(cfg->inner_tci)) != 0) {
            return -1;
        }
    }
    if (bpf_skb_vlan_push(skb, cfg->outer_tpid, bpf_ntohs(cfg->outer_tci)) != 0) {
        return -1;
    }
    return 0;
}

#endif /* __LD_CHAIN_VLAN_ENCAP_H__ */
