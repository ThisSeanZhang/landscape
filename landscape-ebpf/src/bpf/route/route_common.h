#ifndef __LD_ROUTE_COMMON_H__
#define __LD_ROUTE_COMMON_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>

#include "base/landscape.h"

#define WAN_CACHE 0
#define LAN_CACHE 1

#define ROUTE_TYPE_LAN 0
#define ROUTE_TYPE_NEXTHOP 1
#define ROUTE_TYPE_WAN 2

/* Maximum forwarding targets in one per-flow selector. Must match the Rust
 * `ROUTE_MAX_TARGETS` and the `MAX_FLOW_TARGETS` config bound. */
#define ROUTE_MAX_TARGETS 16

/* `route*_target_info.target_kind`: how a WAN route target is realized.
 * Values must stay in sync with `RouteTargetKind` in landscape-common. */
#define ROUTE_TARGET_KIND_WAN_LINK 0U
#define ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER 1U
#define ROUTE_TARGET_KIND_NATIVE_CONTAINER 2U

static __always_inline bool route_target_kind_is_container(u8 kind) {
    return kind != ROUTE_TARGET_KIND_WAN_LINK;
}

/* `route*_target_bank.header` bit 0 (`type`): FlowBalanceMode. */
#define ROUTE_TARGET_TYPE_DST_IP 0ULL
#define ROUTE_TARGET_TYPE_FIVE_TUPLE 1ULL

/* Fragment tracking flags in `route4_context` / `route6_context`. */
#define ROUTE_FRAG_TRACK_FIRST 0x01U
#define ROUTE_FRAG_MISS 0x02U

/* Unified synthetic L4 protocol tag for portless / non-5-tuple L3 protocols
 * (GRE, ESP, AH, SCTP, non-Echo/non-quoted ICMP, etc.) so FiveTuple mode
 * caches them in L2 under `(saddr, daddr, 0, 0, 0xFF)` without writing L1 or
 * pinning subsequent TCP/UDP 5-tuple flows. */
#define ROUTE_L4_PROTO_PORTLESS 0xffU

struct route_view {
    u32 l3_offset;
    u8 l3_protocol;
};

/* Carry a rule-selected CAKE tin minor to the egress exit via skb->priority.
 * The egress exits (`tc_wan_egress_exit_redirect` / `tc_wan_pppoe_exit_redirect`)
 * normalize unclassified (`0`) or out-of-range values to Best Effort (`2`) and
 * fold the chain id into the high half:
 *   skb->priority = ((0x100 + chain_id) << 16) | tin_minor
 * Normalizing unclassified traffic to `priority = 0` at LAN ingress guarantees
 * recycled skbs cannot leak a stale low nibble before egress maps it to BE. */
static __always_inline void tc_apply_qos_priority(struct __sk_buff *skb, u8 qos) {
    skb->priority = (qos >= 1U && qos <= 4U) ? (u32)qos : 0U;
}

static __always_inline int scan_route_packet(struct __sk_buff *skb, u32 l3_offset,
                                             struct route_view *view) {
    if (!view) return TC_ACT_UNSPEC;

    int ret = current_l3_protocol(skb, l3_offset, &view->l3_protocol);
    if (ret != TC_ACT_OK) return ret;

    view->l3_offset = l3_offset;
    return TC_ACT_OK;
}

static __always_inline u16 route_flow_mark_vlan_id(u32 mark_value) {
    return get_flow_vlan_id(get_flow_id(mark_value));
}

/* Murmur3-style 32-bit finalizer: spread the selection key across the whole
 * [0, 2^32) range so the cumulative cut thresholds keep their exact weights. */
static __always_inline u32 route_hash_mix32(u32 x) {
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    return x ^ (x >> 16);
}

#endif /* __LD_ROUTE_COMMON_H__ */
