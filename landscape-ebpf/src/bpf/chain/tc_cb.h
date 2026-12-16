#ifndef __LD_TC_CB_H_
#define __LD_TC_CB_H_

#include <vmlinux.h>

// Family-indexed chain slots (see chain/tc_stage.h).  Defined here because
// the chain roots do not include tc_stage.h.
#define TC_SLOT_V4 0
#define TC_SLOT_V6 1

/*
 * skb->cb control block (5 x u32):
 *
 *   cb[0]  b0       forwarded (routing entered another chain)
 *          b1       IPv4 rerouted from another egress, skb can carry the old dst
 *   cb[1]  b0-b7    l3 offset (stamped by the chain root)
 *          b16-b31   chain id
 *
 *   LAN member ingress temporarily uses cb[3] for the internal VID (bits 0..11),
 *   wire tag presence (bit 16) and tagged membership (bit 17). cb[4] holds
 *   the SVI ifindex. The route worker clears both before returning to the
 *   bridge or handing off to egress.
 *
 *   cb[2]  IPv4 neighbour resolution state for the current egress traversal
 *   cb[3]  selected IPv4 next hop (network byte order; zero for kernel route lookup)
 *   cb[4]  egress interface for neighbour resolution
 */

#define TC_LAN_TAG_PRESENT (1U << 16)
#define TC_LAN_TAGGED_MEMBER (1U << 17)
#define TC_CB_REROUTED (1U << 1)
#define TC_CB_NEIGH4_PENDING 0x4e483450U
#define TC_CB_NEIGH4_REDIRECT 0x4e483452U

static __always_inline bool tc_cb_forwarded(const struct __sk_buff *skb) { return skb->cb[0] & 1; }

static __always_inline void tc_cb_mark_forwarded(struct __sk_buff *skb, u32 chain_id) {
    u32 cb1 = skb->cb[1];
    skb->cb[0] = 1;
    skb->cb[2] = 0;
    skb->cb[1] = (cb1 & 0xFFFFu) | (chain_id << 16);
}

static __always_inline u16 tc_cb_chain(const struct __sk_buff *skb) { return skb->cb[1] >> 16; }

static __always_inline u8 tc_cb_l3_offset(const struct __sk_buff *skb) { return skb->cb[1] & 0xFF; }

static __always_inline void tc_cb_ingress_stamp(struct __sk_buff *skb, u32 l3_offset,
                                                u32 chain_id) {
    skb->cb[1] = (chain_id << 16) | (l3_offset & 0xFF);
}

#endif /* __LD_TC_CB_H_ */
