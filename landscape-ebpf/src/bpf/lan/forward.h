#ifndef __LD_LAN_FORWARD_H__
#define __LD_LAN_FORWARD_H__

#include "base/landscape.h"
#include "chain/tc_cb.h"
#include "route/route_common.h"
#include "neigh/vmac.h"

// The route selects the logical LAN. Only a resolved member bypasses the
// SVI, which otherwise performs VLAN encapsulation and bridge forwarding.
static __always_inline int lan_redirect_member(struct __sk_buff *skb, u32 svi, u16 vid,
                                               const struct vmac_value *value) {
    u32 member = value->member_ifindex;
    if (!vid || !member) return bpf_redirect(svi, 0);
    if (value->tagged && bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), vid)) return TC_ACT_SHOT;
    return bpf_redirect(member, 0);
}

// Call only once a forwarding destination is known. No path may return to
// the bridge after this point: the original VLAN may already be gone.
static __always_inline int lan_prepare_redirect(struct __sk_buff *skb) {
    if (skb->cb[3] & TC_LAN_TAG_PRESENT) {
        if (bpf_skb_vlan_pop(skb)) return TC_ACT_SHOT;
        skb->cb[1] = sizeof(struct ethhdr);
    }
    return TC_ACT_OK;
}

// Cold, cached and reverse-pinned traffic all leave the member through here.
// Any Docker flow tag must replace the LAN tag, never stack on top of it.
static __always_inline int lan_redirect_wan(struct __sk_buff *skb, u32 ifindex, u32 chain_id,
                                            bool docker, u32 mark) {
    if (lan_prepare_redirect(skb) != TC_ACT_OK) return TC_ACT_SHOT;
    if (docker) {
        if (bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), route_flow_mark_vlan_id(mark)))
            return TC_ACT_SHOT;
    } else {
        tc_cb_mark_forwarded(skb, chain_id);
    }
    return bpf_redirect(ifindex, 0);
}

#endif
