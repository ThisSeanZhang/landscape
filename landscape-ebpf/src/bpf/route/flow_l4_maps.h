#ifndef __LD_FLOW_L4_MAPS_H__
#define __LD_FLOW_L4_MAPS_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "route/route_common.h"

#define FLOW_L4_MAX_RULES_PER_FLOW 32

#define FLOW_L4_PROTO_ANY 0U
#define FLOW_L4_PROTO_TCP 6U
#define FLOW_L4_PROTO_UDP 17U

#define FLOW_L4_EVAL_OK 0
#define FLOW_L4_EVAL_FRAG_DROP 1

struct flow_l4_rule_entry {
    u32 mark;
    u16 start_port;
    u16 end_port;
    u16 priority;
    u8 l4_proto;
    u8 qos;
    u8 _pad[4];
} __flow_l4_rule_entry;

_Static_assert(sizeof(struct flow_l4_rule_entry) == 16, "flow_l4_rule_entry must be 16 bytes");

struct flow_l4_rule_set {
    u32 count;
    struct flow_l4_rule_entry entries[FLOW_L4_MAX_RULES_PER_FLOW];
} __flow_l4_rule_set;

_Static_assert(sizeof(struct flow_l4_rule_set) == 516, "flow_l4_rule_set must be 516 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct flow_l4_rule_set);
    __uint(max_entries, 256);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} flow_l4_rule_map SEC(".maps");

static __always_inline int flow_eval_l4_rules(u32 src_flow_id, u8 l4_protocol, __be16 dport_be,
                                              u8 frag_flags, u32 *flow_mark_action_io,
                                              u16 *priority_io, u8 *qos_io, bool *force_l2_out) {
    const struct flow_l4_rule_set *l4_set = bpf_map_lookup_elem(&flow_l4_rule_map, &src_flow_id);
    if (unlikely(l4_set == NULL)) {
        return FLOW_L4_EVAL_OK;
    }

    u32 cnt = l4_set->count;
    if (likely(cnt == 0U)) {
        return FLOW_L4_EVAL_OK;
    }

    u16 best_prio = *priority_io;
    if (best_prio < l4_set->entries[0].priority) {
        return FLOW_L4_EVAL_OK;
    }

    if (force_l2_out) {
        *force_l2_out = true;
    }

    if (unlikely(frag_flags & ROUTE_FRAG_MISS)) {
        return FLOW_L4_EVAL_FRAG_DROP;
    }

    if (l4_protocol != FLOW_L4_PROTO_TCP && l4_protocol != FLOW_L4_PROTO_UDP) {
        return FLOW_L4_EVAL_OK;
    }

    u16 host_dport = bpf_ntohs(dport_be);
    if (host_dport == 0U) {
        return FLOW_L4_EVAL_OK;
    }

    if (cnt > FLOW_L4_MAX_RULES_PER_FLOW) {
        cnt = FLOW_L4_MAX_RULES_PER_FLOW;
    }

#pragma clang loop unroll(disable)
    for (u32 i = 0; i < FLOW_L4_MAX_RULES_PER_FLOW; i++) {
        if (i >= cnt) break;
        const struct flow_l4_rule_entry *e = &l4_set->entries[i];
        if (e->priority > best_prio) break;
        if ((e->l4_proto == FLOW_L4_PROTO_ANY || e->l4_proto == l4_protocol) &&
            host_dport >= e->start_port && host_dport <= e->end_port) {
            *flow_mark_action_io = e->mark;
            *priority_io = e->priority;
            // `e->qos` is `QOS_UNSET` (255) when this port rule has none
            // configured; inherit the qos resolved by IP/DNS instead.
            if (qos_io && e->qos >= 1U && e->qos <= 4U) *qos_io = e->qos;
            break;
        }
    }

    return FLOW_L4_EVAL_OK;
}

#endif /* __LD_FLOW_L4_MAPS_H__ */
