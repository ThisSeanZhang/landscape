#ifndef __LD_TC_HANDOFF_H_
#define __LD_TC_HANDOFF_H_

#include <bpf/bpf_endian.h>
#include "chain/xdp_meta.h"
#include "chain/tc_cb.h"
#include "route/route_common.h"

const volatile bool xdp_handoff_enabled = false;

static __always_inline int xdp_handoff_check_tagged(struct __sk_buff *skb, bool from_lan,
                                                    bool tagged) {
    if (!xdp_handoff_enabled) return TC_ACT_OK;

    void *dm = (void *)(long)skb->data_meta;
    void *d = (void *)(long)skb->data;
    if (dm + sizeof(struct xdp_handoff_meta) <= d) {
        struct xdp_handoff_meta *ho = dm;
        if (ho->magic == XDP_HANDOFF_DOCKER_MAGIC) {
            u32 ho_mark = ho->payload.docker.mark;
            u32 ho_ifindex = ho->payload.docker.target_ifindex;
            u16 vlan_id = route_flow_mark_vlan_id(ho_mark);
            if (tagged && bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
            int ret = bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), vlan_id);
            if (ret) return TC_ACT_SHOT;
            return bpf_redirect(ho_ifindex, 0);
        }
        if (ho->magic == XDP_HANDOFF_TC_REDIRECT_MAGIC) {
            skb->mark = ho->payload.tc_redirect.mark;
            if (from_lan && ho->payload.tc_redirect.qos)
                tc_apply_qos_priority(skb, ho->payload.tc_redirect.qos);
            // Stamp cb like pick_wan does: the target's tc egress entry enters the
            // link chain through these flags. Without them the skb carries stale cb
            // from recycled sk_buffs and dies at the egress root tail call.
            tc_cb_mark_forwarded(skb, ho->payload.tc_redirect.link_chain_id);
            u32 target = ho->payload.tc_redirect.target_ifindex;
            u16 vid = ho->payload.tc_redirect.lan_vid;
            if (tagged) {
                if (bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
                skb->cb[1] = (skb->cb[1] & 0xffff0000) | sizeof(struct ethhdr);
            }
            if (!from_lan && vid && bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), vid))
                return TC_ACT_SHOT;
            return bpf_redirect(target, 0);
        }
        if (ho->magic == XDP_HANDOFF_TC_REDIRECT_NEIGH_MAGIC) {
            struct bpf_redir_neigh param = {};
            if (skb->protocol == ETH_IPV4) {
                param.nh_family = AF_INET;
            } else if (skb->protocol == ETH_IPV6) {
                param.nh_family = AF_INET6;
            } else {
                return TC_ACT_SHOT;
            }
            __builtin_memcpy(param.ipv6_nh, ho->payload.tc_redirect_neigh.nh_addr,
                             sizeof(param.ipv6_nh));
            return bpf_redirect_neigh(ho->payload.tc_redirect_neigh.target_ifindex, &param,
                                      sizeof(param), 0);
        }
    }

    return from_lan ? TC_ACT_OK : TC_ACT_UNSPEC;
}

static __always_inline int xdp_handoff_check(struct __sk_buff *skb, bool from_lan) {
    return xdp_handoff_check_tagged(skb, from_lan, false);
}

#endif /* __LD_TC_HANDOFF_H_ */
