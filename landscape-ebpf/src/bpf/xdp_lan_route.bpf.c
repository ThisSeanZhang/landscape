#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"

#include "lan/xdp.h"
#include "chain/redirect_able.h"
#include "chain/xdp_wan_maps.h"
#include "chain/xdp_lan_maps.h"

#include "route/route4_context.h"
#include "route/route6_context.h"
#include "route/xdp_route_l4.h"
#include "route/flow4_maps.h"
#include "route/route4_cache.h"
#include "route/route4_lan.h"
#include "route/route4_slot.h"
#include "route/flow6_maps.h"
#include "route/route6_cache.h"
#include "route/route6_lan.h"
#include "route/route6_slot.h"

#include "route/flow_match.h"
#include "neigh/neigh_ip4.h"
#include "neigh/neigh_ip6.h"
#include "route/neigh_learn.h"

char LICENSE[] SEC("license") = "GPL";

// Shared by all LAN programs. A single mmap-able 136-byte state holds a
// global active count, a fail-safe handoff flag (armed when startup preseed
// cannot read desired shaper config), and a 1024-bit chain bitmap so unshaped
// warm hits skip per-chain lookup in a single L1 load + predicted-not-taken branch.
struct shaped_chains_state {
    u32 active_count;
    u32 fail_safe_all;
    u64 bits[XDP_PIPE_MAX_ENTRIES / 64];
};

_Static_assert(sizeof(struct shaped_chains_state) == 136,
               "shaped_chains_state layout must match Rust mirror");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct shaped_chains_state);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_MMAPABLE);
} shaped_chains SEC(".maps");

// Counts XDP->TC handoff metadata allocation failures on untouched LAN frames
// that fell back safely to normal TC ingress classification via XDP_PASS.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
} xdp_meta_fail_cnt SEC(".maps");

static __always_inline void xdp_handoff_meta_fail_inc(void) {
    u32 zero = 0;
    u64 *cnt = bpf_map_lookup_elem(&xdp_meta_fail_cnt, &zero);
    if (cnt) (*cnt)++;
}

static __always_inline u8 shaped_tin(u32 chain, u8 qos) {
    u32 zero = 0;
    const struct shaped_chains_state *sc = bpf_map_lookup_elem(&shaped_chains, &zero);
    if (likely(!sc || *(volatile const u32 *)&sc->active_count == 0U)) return 0;
    if (unlikely(*(volatile const u32 *)&sc->fail_safe_all != 0U))
        return qos >= 1 && qos <= 4 ? qos : 2;
    if (unlikely(chain >= XDP_PIPE_MAX_ENTRIES)) return 0;
    u64 word = *(volatile const u64 *)&sc->bits[chain >> 6];
    if (!(word & (1ULL << (chain & 63U)))) return 0;
    // Even unclassified traffic must traverse HTB and the default BE tin.
    return qos >= 1 && qos <= 4 ? qos : 2;
}

// ── XDP flow_id matching (MAC at eth->h_source, no current_l3_offset check needed) ──

static __always_inline int xdp_match_flow_id_v4(struct xdp_md *ctx, __be32 saddr,
                                                u32 *default_flow_id_) {
    struct flow_match_key match_key = {};
    u32 ret_flow_id = *default_flow_id_;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return -1;

    __builtin_memcpy(match_key.mac.mac, eth->h_source, 6);
    match_key.prefixlen = FLOW_MAC_MATCH_LEN;
    match_key.is_match_ip = FLOW_ENTRY_MODE_MAC;

    u32 *flow_id_ptr = bpf_map_lookup_elem(&flow_match_map, &match_key);
    if (flow_id_ptr != NULL) {
        ret_flow_id = *flow_id_ptr;
    }

    match_key.l3_protocol = LANDSCAPE_IPV4_TYPE;
    match_key.is_match_ip = FLOW_ENTRY_MODE_IP;
    match_key.prefixlen = FLOW_IP_IPV4_MATCH_LEN;
    match_key.src_addr.in6_u.u6_addr32[0] = saddr;

    flow_id_ptr = bpf_map_lookup_elem(&flow_match_map, &match_key);
    if (flow_id_ptr != NULL) {
        ret_flow_id = *flow_id_ptr;
    }

    *default_flow_id_ = ret_flow_id;
    return 0;
}

static __always_inline int xdp_match_flow_id_v6(struct xdp_md *ctx, const struct in6_addr *saddr,
                                                u32 *default_flow_id_) {
    struct flow_match_key match_key = {};
    u32 ret_flow_id = *default_flow_id_;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return -1;

    __builtin_memcpy(match_key.mac.mac, eth->h_source, 6);
    match_key.prefixlen = FLOW_MAC_MATCH_LEN;
    match_key.is_match_ip = FLOW_ENTRY_MODE_MAC;

    u32 *flow_id_ptr = bpf_map_lookup_elem(&flow_match_map, &match_key);
    if (flow_id_ptr != NULL) {
        ret_flow_id = *flow_id_ptr;
    }

    match_key.l3_protocol = LANDSCAPE_IPV6_TYPE;
    match_key.is_match_ip = FLOW_ENTRY_MODE_IP;
    match_key.prefixlen = FLOW_IP_IPV6_MATCH_LEN;
    COPY_ADDR_FROM(match_key.src_addr.in6_u.u6_addr32, saddr->in6_u.u6_addr8);

    flow_id_ptr = bpf_map_lookup_elem(&flow_match_map, &match_key);
    if (flow_id_ptr != NULL) {
        ret_flow_id = *flow_id_ptr;
    }

    *default_flow_id_ = ret_flow_id;
    return 0;
}

// ── XDP-adapted flow_verdict ──

// Verify rule selection separately from the arena cache writer. Call both
// from the entry point to keep their stack frames disjoint.
struct xdp_flow_result {
    u32 mark;
    u32 lan_gen;
    u32 lan_rule_seq;
    u8 qos;
    bool force_l2;
};

__noinline int xdp_route4_flow_verdict(struct xdp_md *ctx, const struct route4_context *context,
                                       struct xdp_flow_result *result) {
    if (!context || !result) return XDP_DROP;
    u8 *qos = &result->qos;
    volatile u32 flow_id = result->mark & 0xff;
    u8 flow_action;

    if (xdp_match_flow_id_v4(ctx, context->saddr, (u32 *)&flow_id)) {
        return XDP_DROP;
    }
    const u32 src_flow_id = flow_id;

    volatile u32 flow_mark_action = result->mark;
    volatile u16 priority = 0xFFFF;

    struct flow_ip_trie_key_v4 ip_trie_key = {.prefixlen = 32, .addr = context->daddr};
    struct flow_ip_trie_value_v4 *ip_flow_mark_value = NULL;
    void *ip_rules_map = bpf_map_lookup_elem(&flow4_ip_map, &flow_id);
    if (ip_rules_map != NULL) {
        ip_flow_mark_value = bpf_map_lookup_elem(ip_rules_map, &ip_trie_key);
        if (ip_flow_mark_value != NULL) {
            flow_mark_action = ip_flow_mark_value->mark;
            priority = ip_flow_mark_value->priority;
            if (ip_flow_mark_value->qos >= 1U && ip_flow_mark_value->qos <= 4U)
                *qos = ip_flow_mark_value->qos;
        }
    }

    struct flow_dns_match_key_v4 dns_key = {.addr = context->daddr};
    struct flow_dns_match_value_v4 *dns_rule_value = NULL;
    void *dns_rules_map = bpf_map_lookup_elem(&flow4_dns_map, &flow_id);
    if (dns_rules_map != NULL) {
        dns_rule_value = bpf_map_lookup_elem(dns_rules_map, &dns_key);
        if (dns_rule_value != NULL && dns_rule_value->priority <= priority) {
            flow_mark_action = dns_rule_value->mark;
            priority = dns_rule_value->priority;
            if (dns_rule_value->qos >= 1U && dns_rule_value->qos <= 4U) *qos = dns_rule_value->qos;
        }
    }

    u32 l4_mark = flow_mark_action;
    u16 l4_prio = priority;
    if (unlikely(flow_eval_l4_rules(src_flow_id, context->l4_protocol, context->dport,
                                    context->frag_flags, &l4_mark, &l4_prio, qos,
                                    &result->force_l2) == FLOW_L4_EVAL_FRAG_DROP)) {
        return XDP_DROP;
    }
    flow_mark_action = l4_mark;
    priority = l4_prio;

    flow_action = get_flow_action(flow_mark_action);
    if (flow_action == FLOW_KEEP_GOING) {
        flow_mark_action = replace_flow_id(flow_mark_action, flow_id & 0xFF);
    } else if (flow_action == FLOW_DIRECT) {
        flow_mark_action = replace_flow_id(flow_mark_action, 0);
        goto keep_going;
    } else if (flow_action == FLOW_DROP) {
        return XDP_DROP;
    }

keep_going:
    result->mark = flow_mark_action;
    return 0;
}

__noinline int xdp_route6_flow_verdict(struct xdp_md *ctx, const struct route6_context *context,
                                       struct xdp_flow_result *result) {
    if (!context || !result) return XDP_DROP;
    u8 *qos = &result->qos;
    volatile u32 flow_id = result->mark & 0xff;
    u8 flow_action;

    if (xdp_match_flow_id_v6(ctx, &context->saddr, (u32 *)&flow_id)) {
        return XDP_DROP;
    }
    const u32 src_flow_id = flow_id;

    volatile u32 flow_mark_action = result->mark;
    volatile u16 priority = 0xFFFF;

    struct flow_ip_trie_key_v6 ip_trie_key = {.prefixlen = 128};
    COPY_ADDR_FROM(ip_trie_key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);
    struct flow_ip_trie_value_v6 *ip_flow_mark_value = NULL;
    void *ip_rules_map = bpf_map_lookup_elem(&flow6_ip_map, &flow_id);
    if (ip_rules_map != NULL) {
        ip_flow_mark_value = bpf_map_lookup_elem(ip_rules_map, &ip_trie_key);
        if (ip_flow_mark_value != NULL) {
            flow_mark_action = ip_flow_mark_value->mark;
            priority = ip_flow_mark_value->priority;
            if (ip_flow_mark_value->qos >= 1U && ip_flow_mark_value->qos <= 4U)
                *qos = ip_flow_mark_value->qos;
        }
    }

    struct flow_dns_match_key_v6 dns_key = {};
    dns_key.addr = context->daddr;
    struct flow_dns_match_value_v6 *dns_rule_value = NULL;
    void *dns_rules_map = bpf_map_lookup_elem(&flow6_dns_map, &flow_id);
    if (dns_rules_map != NULL) {
        dns_rule_value = bpf_map_lookup_elem(dns_rules_map, &dns_key);
        if (dns_rule_value != NULL && dns_rule_value->priority <= priority) {
            flow_mark_action = dns_rule_value->mark;
            priority = dns_rule_value->priority;
            if (dns_rule_value->qos >= 1U && dns_rule_value->qos <= 4U) *qos = dns_rule_value->qos;
        }
    }

    u32 l4_mark = flow_mark_action;
    u16 l4_prio = priority;
    if (unlikely(flow_eval_l4_rules(src_flow_id, context->l4_protocol, context->dport,
                                    context->frag_flags, &l4_mark, &l4_prio, qos,
                                    &result->force_l2) == FLOW_L4_EVAL_FRAG_DROP)) {
        return XDP_DROP;
    }
    flow_mark_action = l4_mark;
    priority = l4_prio;

    flow_action = get_flow_action(flow_mark_action);
    if (flow_action == FLOW_KEEP_GOING) {
        flow_mark_action = replace_flow_id(flow_mark_action, flow_id & 0xFF);
    } else if (flow_action == FLOW_DIRECT) {
        flow_mark_action = replace_flow_id(flow_mark_action, 0);
        goto keep_going;
    } else if (flow_action == FLOW_DROP) {
        return XDP_DROP;
    }

keep_going:
    result->mark = flow_mark_action;
    return 0;
}

// One shared worker per family for all member ports. The standalone route fixtures
// inject untagged frames directly without a preceding member program.
const volatile bool from_member = false;

static __always_inline int set_wan_meta(struct xdp_md *ctx, u32 mark, u32 target) {
    struct xdp_pipe_meta meta = {.mark = mark, .target_ifindex = target};
    // Reuse the member's storage even when a direct test invocation runs
    // the same frame repeatedly. Never grow metadata on each warm hit.
    void *dm = ctx_data_meta(ctx);
    if (dm + sizeof(meta) > ctx_data(ctx)) return xdp_set_meta(ctx, &meta);
    __builtin_memcpy(dm, &meta, sizeof(meta));
    return 0;
}

// Strip a LAN tag only when entering a native WAN chain. An XDP_PASS to
// TC retains the outer tag, including on a failed metadata allocation.
static __always_inline int enter_wan(struct xdp_md *ctx, u32 chain, bool tagged) {
    if (tagged) {
        void *data = ctx_data(ctx);
        if (data + 18 > ctx_data_end(ctx)) return XDP_DROP;
        u8 macs[12];
        __builtin_memcpy(macs, data, sizeof(macs));
        if (bpf_xdp_adjust_head(ctx, 4)) return XDP_DROP;
        data = ctx_data(ctx);
        if (data + 14 > ctx_data_end(ctx)) return XDP_DROP;
        __builtin_memcpy(data, macs, sizeof(macs));
    }
    bpf_tail_call(ctx, &xdp_lan_pipe_root_progs, chain);
    return XDP_DROP;
}

// A cross-LAN miss is resolved by the TC member (including SVI fallback).
// No packet edits are allowed before deciding which hook owns forwarding.
static __always_inline int member_exit(struct xdp_md *ctx, bool tagged,
                                       const struct vmac_value *value, const u8 *gateway, u16 vid) {
    u32 index = value->member_ifindex;
    if (!vid || !index || !xdp_redirect_target_able(index)) return XDP_PASS;
    bool push = value->tagged;
    if (push != tagged && bpf_xdp_adjust_head(ctx, push ? -4 : 4)) return XDP_PASS;
    struct ethhdr *eth = ctx_data(ctx);
    void *end = ctx_data_end(ctx);
    if ((void *)(eth + 1) > end) return XDP_DROP;
    __builtin_memcpy(eth->h_dest, value->mac, 6);
    __builtin_memcpy(eth->h_source, gateway, 6);
    if (push) {
        struct vlan_hdr *tag = (void *)(eth + 1);
        if ((void *)(tag + 1) > end) return XDP_DROP;
        eth->h_proto = bpf_htons(ETH_P_8021Q);
        tag->h_vlan_TCI = bpf_htons(vid);
    }
    if (index == ctx->ingress_ifindex) return XDP_TX;
    return bpf_redirect(index, 0);
}

// ── LAN→LAN redirect (shared with xdp_wan_route) ──

static __noinline int xdp_route4_lan_redirect_check_in_lan(struct xdp_md *ctx,
                                                           struct route4_context *context,
                                                           const struct xdp_lan_ingress *in) {
    struct route4_lan_key key = {.prefixlen = 32, .addr = context->daddr};
    struct vmac4_key mac_key = {.addr = context->daddr};
    struct vmac_value *mac_val;
    int ret;

    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &key);
    if (lan_info == NULL) return 0;

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        if (lan_info->addr == context->daddr) return XDP_PASS;
        return 0;
    }

    if (lan_info->ifindex == in->svi_ifindex) return XDP_PASS;
    if (from_member && !lan_info->has_mac) return XDP_PASS;
    if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == context->daddr) return XDP_PASS;

    if (lan_info->has_mac) {
        mac_key.addr = lan_info->route_type == ROUTE_TYPE_NEXTHOP ? lan_info->addr : context->daddr;
        mac_key.ifindex = lan_info->ifindex;
        mac_val = bpf_map_lookup_elem(&ip4_vmac, &mac_key);
        if (from_member) {
            if (!mac_val) return XDP_PASS;
            return member_exit(ctx, in->tagged, mac_val, lan_info->mac_addr, lan_info->vid);
        }
        if (mac_val) {
            void *data = (void *)(long)ctx->data;
            void *data_end = (void *)(long)ctx->data_end;
            struct ethhdr *eth = data;
            if ((void *)(eth + 1) > data_end) return XDP_PASS;
            __builtin_memcpy(eth->h_dest, mac_val->mac, 6);
            __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
            ret = xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, 0, 0);
            // ld_from_lan_log("bpf_redirect 1 %pI4 -> %pI4 idx: %d ret: %d", &context->saddr,
            //            &context->daddr, lan_info->ifindex, ret);
            return ret;
        }

        struct bpf_fib_lookup fib = {};
        fib.family = AF_INET;
        fib.tot_len = sizeof(struct iphdr);
        fib.ipv4_src = context->saddr;
        fib.ipv4_dst = mac_key.addr;
        fib.ifindex = ctx->ingress_ifindex;

        int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT);
        if (rc == BPF_FIB_LKUP_RET_SUCCESS && fib.ifindex == lan_info->ifindex) {
            if (fib.ifindex == ctx->ingress_ifindex) return XDP_PASS;

            struct vmac_value new_val = {.member_ifindex = lan_info->vid ? 0 : lan_info->ifindex,
                                         .proto = ETH_IPV4};
            __builtin_memcpy(new_val.mac, fib.dmac, 6);
            __builtin_memcpy(new_val.dev_mac, lan_info->mac_addr, 6);
            bpf_map_update_elem(&ip4_vmac, &mac_key, &new_val, BPF_NOEXIST);

            void *data = (void *)(long)ctx->data;
            void *data_end = (void *)(long)ctx->data_end;
            struct ethhdr *eth = data;
            if ((void *)(eth + 1) > data_end) return XDP_PASS;
            __builtin_memcpy(eth->h_dest, fib.dmac, 6);
            __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
            // ld_from_lan_log("bpf_redirect 2");
            return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, 0, 0);
        }
        return 0;
    }

    // ld_from_lan_log("bpf_redirect 3");
    return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, 0, 0);
}

static __noinline int xdp_route6_lan_redirect_check_in_lan(struct xdp_md *ctx,
                                                           struct route6_context *context,
                                                           const struct xdp_lan_ingress *in) {
    struct route6_lan_key key = {.prefixlen = 128};
    struct vmac_value *mac_val;
    COPY_ADDR_FROM(key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);

    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &key);
    if (lan_info == NULL) return 0;

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        if (ip_addr_equal_in6(&lan_info->addr, &context->daddr)) return XDP_PASS;
        return 0;
    }

    if (lan_info->ifindex == in->svi_ifindex) return XDP_PASS;
    if (from_member && !lan_info->has_mac) return XDP_PASS;
    if (lan_info->route_type == ROUTE_TYPE_LAN &&
        ip_addr_equal_in6(&lan_info->addr, &context->daddr))
        return XDP_PASS;

    if (lan_info->has_mac) {
        struct vmac6_key hop_key = {.ifindex = lan_info->ifindex};
        COPY_ADDR_FROM(hop_key.addr.in6_u.u6_addr32, lan_info->route_type == ROUTE_TYPE_NEXTHOP
                                                         ? lan_info->addr.in6_u.u6_addr32
                                                         : context->daddr.in6_u.u6_addr32);
        mac_val = bpf_map_lookup_elem(&ip6_vmac, &hop_key);
        if (from_member) {
            if (!mac_val) return XDP_PASS;
            return member_exit(ctx, in->tagged, mac_val, lan_info->mac_addr, lan_info->vid);
        }
        if (mac_val) {
            void *data = (void *)(long)ctx->data;
            void *data_end = (void *)(long)ctx->data_end;
            struct ethhdr *eth = data;
            if ((void *)(eth + 1) > data_end) return XDP_PASS;
            __builtin_memcpy(eth->h_dest, mac_val->mac, 6);
            __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
            return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, 0, 0);
        }

        struct bpf_fib_lookup fib = {};
        fib.family = AF_INET6;
        fib.tot_len = sizeof(struct ipv6hdr);
        COPY_ADDR_FROM(fib.ipv6_src, context->saddr.in6_u.u6_addr32);
        COPY_ADDR_FROM(fib.ipv6_dst, hop_key.addr.in6_u.u6_addr32);
        fib.ifindex = ctx->ingress_ifindex;

        int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT);
        if (rc == BPF_FIB_LKUP_RET_SUCCESS && fib.ifindex == lan_info->ifindex) {
            if (fib.ifindex == ctx->ingress_ifindex) return XDP_PASS;

            struct vmac_value new_val = {.member_ifindex = lan_info->vid ? 0 : lan_info->ifindex,
                                         .proto = ETH_IPV6};
            __builtin_memcpy(new_val.mac, fib.dmac, 6);
            __builtin_memcpy(new_val.dev_mac, lan_info->mac_addr, 6);
            bpf_map_update_elem(&ip6_vmac, &hop_key, &new_val, BPF_NOEXIST);

            void *data = (void *)(long)ctx->data;
            void *data_end = (void *)(long)ctx->data_end;
            struct ethhdr *eth = data;
            if ((void *)(eth + 1) > data_end) return XDP_PASS;
            __builtin_memcpy(eth->h_dest, fib.dmac, 6);
            __builtin_memcpy(eth->h_source, lan_info->mac_addr, 6);
            return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, 0, 0);
        }
        return 0;
    }

    return xdp_redirect_or_tc_handoff(ctx, lan_info->ifindex, 0, 0);
}

// ── search_cache_in_lan: cache lookup → return tailcall chain or XDP action ──

#define XDP_DO_TAILCALL (-1000)

static __noinline int xdp_route4_search_cache_sub(struct xdp_md *ctx,
                                                  const struct route4_context *context,
                                                  u32 *chain_out, bool *store_frag_out) {
    struct route4_cache_value target = {};
    if (!rt_cache_lookup_v4(context->saddr, context->daddr, context->sport, context->dport,
                            context->l4_protocol, &target)) {
        return 0;
    }

    if (target.is_pinned || target.ifindex != 0) {
        if (!target.ifindex) return XDP_DROP;
        *store_frag_out = true;
        if (route_target_kind_is_container(target.target_kind)) {
            xdp_set_docker_meta(ctx, target.mark_value, target.ifindex);
            return XDP_PASS;
        }
        u8 tin = shaped_tin(target.link_chain_id, target.qos);
        if (unlikely(tin || !target.xdp_redirect_able)) {
            int ret = xdp_set_tc_redirect_meta(ctx, target.mark_value, target.ifindex,
                                               target.link_chain_id, tin);
            if (unlikely(ret)) {
                // Packet L2 headers are untouched and TC ingress is attached:
                // fall back safely to full TC classification instead of dropping.
                xdp_handoff_meta_fail_inc();
                return XDP_PASS;
            }
            return XDP_PASS;
        }
        if (set_wan_meta(ctx, target.mark_value, target.ifindex)) return XDP_PASS;
        *chain_out = target.link_chain_id;
        return XDP_DO_TAILCALL;
    }
    return 0;
}

static __noinline int xdp_route6_search_cache_sub(struct xdp_md *ctx,
                                                  const struct route6_context *context,
                                                  u32 *chain_out, bool *store_frag_out) {
    struct route6_cache_value target = {};
    if (!rt_cache_lookup_v6(&context->saddr, &context->daddr, context->sport, context->dport,
                            context->l4_protocol, &target)) {
        return 0;
    }

    if (target.is_pinned || target.ifindex != 0) {
        if (!target.ifindex) return XDP_DROP;
        *store_frag_out = true;
        if (route_target_kind_is_container(target.target_kind)) {
            xdp_set_docker_meta(ctx, target.mark_value, target.ifindex);
            return XDP_PASS;
        }
        u8 tin = shaped_tin(target.link_chain_id, target.qos);
        if (unlikely(tin || !target.xdp_redirect_able)) {
            int ret = xdp_set_tc_redirect_meta(ctx, target.mark_value, target.ifindex,
                                               target.link_chain_id, tin);
            if (unlikely(ret)) {
                // Packet L2 headers are untouched and TC ingress is attached:
                // fall back safely to full TC classification instead of dropping.
                xdp_handoff_meta_fail_inc();
                return XDP_PASS;
            }
            return XDP_PASS;
        }
        if (set_wan_meta(ctx, target.mark_value, target.ifindex)) return XDP_PASS;
        *chain_out = target.link_chain_id;
        return XDP_DO_TAILCALL;
    }
    return 0;
}

// ── main XDP lan route ──

static __noinline int xdp_lan_route_v4_cold(struct xdp_md *ctx, struct route4_context *context,
                                            u32 *chain_out, bool *store_frag_out,
                                            const struct xdp_flow_result *result) {
    u32 flow_mark = result->mark;
    u8 qos = result->qos;

    const u32 resolved_flow_id = get_flow_id(flow_mark);
    struct route4_target_info picked = {0};
    bool use_l2 = false;
    if (unlikely(!route4_pick_target(resolved_flow_id, context, &picked, &use_l2))) {
        return XDP_DROP;
    }
    if (picked.ifindex == ctx->ingress_ifindex) return XDP_DROP;

    *store_frag_out = true;
    bool cache_l2 = use_l2 || result->force_l2;
    if (likely(!cache_l2 || context->l4_protocol != 0U)) {
        rt4_write_entry_checked(context->saddr, context->daddr, context->sport, context->dport,
                                context->l4_protocol, cache_l2, false, flow_mark, picked.ifindex,
                                picked.has_mac, picked.target_kind, picked.link_chain_id, true, qos,
                                result->lan_gen, result->lan_rule_seq);
    }

    if (route_target_kind_is_container(picked.target_kind)) {
        xdp_set_docker_meta(ctx, flow_mark, picked.ifindex);
        return XDP_PASS;
    }
    u8 tin = shaped_tin(picked.link_chain_id, qos);
    if (tin || !xdp_redirect_target_able(picked.ifindex)) {
        if (unlikely(xdp_set_tc_redirect_meta(ctx, flow_mark, picked.ifindex, picked.link_chain_id,
                                              tin))) {
            xdp_handoff_meta_fail_inc();
            return XDP_PASS;
        }
        return XDP_PASS;
    }

    if (set_wan_meta(ctx, flow_mark, picked.ifindex)) return XDP_PASS;
    *chain_out = picked.link_chain_id;
    return XDP_DO_TAILCALL;
}

static __noinline int xdp_lan_route_v6_cold(struct xdp_md *ctx, struct route6_context *context,
                                            u32 *chain_out, bool *store_frag_out,
                                            const struct xdp_flow_result *result) {
    u32 flow_mark = result->mark;
    u8 qos = result->qos;

    const u32 resolved_flow_id = get_flow_id(flow_mark);
    struct route6_target_info picked = {0};
    bool use_l2 = false;
    if (unlikely(!route6_pick_target(resolved_flow_id, context, &picked, &use_l2))) {
        return XDP_DROP;
    }
    if (picked.ifindex == ctx->ingress_ifindex) return XDP_DROP;

    *store_frag_out = true;
    bool cache_l2 = use_l2 || result->force_l2;
    if (likely(!cache_l2 || context->l4_protocol != 0U)) {
        rt6_write_entry_checked(&context->saddr, &context->daddr, context->sport, context->dport,
                                context->l4_protocol, cache_l2, false, flow_mark, picked.ifindex,
                                picked.has_mac, picked.target_kind, picked.link_chain_id, true, qos,
                                result->lan_gen, result->lan_rule_seq);
    }

    if (route_target_kind_is_container(picked.target_kind)) {
        xdp_set_docker_meta(ctx, flow_mark, picked.ifindex);
        return XDP_PASS;
    }
    u8 tin = shaped_tin(picked.link_chain_id, qos);
    if (tin || !xdp_redirect_target_able(picked.ifindex)) {
        if (unlikely(xdp_set_tc_redirect_meta(ctx, flow_mark, picked.ifindex, picked.link_chain_id,
                                              tin))) {
            xdp_handoff_meta_fail_inc();
            return XDP_PASS;
        }
        return XDP_PASS;
    }

    if (set_wan_meta(ctx, flow_mark, picked.ifindex)) return XDP_PASS;
    *chain_out = picked.link_chain_id;
    return XDP_DO_TAILCALL;
}

static __always_inline bool read_lan_ingress(struct xdp_md *ctx, struct xdp_lan_ingress *in,
                                             __be16 proto) {
    void *data = ctx_data(ctx);
    if (from_member) {
        void *dm = ctx_data_meta(ctx);
        if (dm + sizeof(*in) > data) return false;
        __builtin_memcpy(in, dm, sizeof(*in));
        return in->svi_ifindex != 0;
    }
    // Direct worker fixtures have no member metadata.
    const struct ethhdr *eth = data;
    if ((void *)(eth + 1) > ctx_data_end(ctx) || eth->h_proto != proto ||
        is_broadcast_or_mcast_mac(eth->h_dest))
        return false;
    in->svi_ifindex = ctx->ingress_ifindex;
    return true;
}

SEC("xdp")
int xdp_route4_lan_ingress(struct xdp_md *ctx) {
    struct xdp_lan_ingress in = {};
    if (!read_lan_ingress(ctx, &in, ETH_IPV4)) return XDP_PASS;

    struct route4_context context = {};
    u32 chain_id = 0;
    bool store_frag = false;
    struct xdp_flow_result result = {};

    int ret = xdp_read_ipv4_outbound(ctx, &context, in.tagged);
    if (ret) return ret;
    if (unlikely(is_broadcast_ip4(context.daddr))) return XDP_PASS;

    ret = xdp_route4_search_cache_sub(ctx, &context, &chain_id, &store_frag);
    if (store_frag) route4_frag_cache_store_first(&context);
    if (ret == XDP_DO_TAILCALL) return enter_wan(ctx, chain_id, in.tagged);
    if (ret) return ret;

    if (context.saddr) {
        struct vmac4_key key = {.addr = context.saddr, .ifindex = in.svi_ifindex};
        const struct ethhdr *src_eth = ctx_data(ctx);
        if ((void *)(src_eth + 1) > ctx_data_end(ctx)) return XDP_PASS;
        learn_member_mac(&ip4_vmac, &key, ETH_IPV4, src_eth, ctx->ingress_ifindex,
                         in.tagged_member);
    }
    ret = xdp_route4_lan_redirect_check_in_lan(ctx, &context, &in);
    if (ret) return ret;

    struct rt_cache_lan_epoch epoch = rt_cache_snapshot_lan_epoch();
    result.lan_gen = epoch.lan_gen;
    result.lan_rule_seq = epoch.rule_seq;
    ret = xdp_route4_flow_verdict(ctx, &context, &result);
    if (ret) return ret;
    ret = xdp_lan_route_v4_cold(ctx, &context, &chain_id, &store_frag, &result);
    if (store_frag) route4_frag_cache_store_first(&context);
    if (ret == XDP_DO_TAILCALL) return enter_wan(ctx, chain_id, in.tagged);
    return ret;
}

SEC("xdp")
int xdp_route6_lan_ingress(struct xdp_md *ctx) {
    struct xdp_lan_ingress in = {};
    if (!read_lan_ingress(ctx, &in, ETH_IPV6)) return XDP_PASS;

    struct route6_context context = {};
    u32 chain_id = 0;
    bool store_frag = false;
    struct xdp_flow_result result = {};

    int ret = xdp_read_ipv6_outbound(ctx, &context, in.tagged);
    if (ret) return ret;
    if (unlikely(is_broadcast_ip6(context.daddr.in6_u.u6_addr8))) return XDP_PASS;

    ret = xdp_route6_search_cache_sub(ctx, &context, &chain_id, &store_frag);
    if (store_frag) route6_frag_cache_store_first_xdp(ctx, &context, in.tagged);
    if (ret == XDP_DO_TAILCALL) return enter_wan(ctx, chain_id, in.tagged);
    if (ret) return ret;

    if (!ip_addr_is_zero_in6(&context.saddr)) {
        struct vmac6_key key = {.addr = context.saddr, .ifindex = in.svi_ifindex};
        const struct ethhdr *src_eth = ctx_data(ctx);
        if ((void *)(src_eth + 1) > ctx_data_end(ctx)) return XDP_PASS;
        learn_member_mac(&ip6_vmac, &key, ETH_IPV6, src_eth, ctx->ingress_ifindex,
                         in.tagged_member);
    }
    ret = xdp_route6_lan_redirect_check_in_lan(ctx, &context, &in);
    if (ret) return ret;

    struct rt_cache_lan_epoch epoch = rt_cache_snapshot_lan_epoch();
    result.lan_gen = epoch.lan_gen;
    result.lan_rule_seq = epoch.rule_seq;
    ret = xdp_route6_flow_verdict(ctx, &context, &result);
    if (ret) return ret;
    ret = xdp_lan_route_v6_cold(ctx, &context, &chain_id, &store_frag, &result);
    if (store_frag) route6_frag_cache_store_first_xdp(ctx, &context, in.tagged);
    if (ret == XDP_DO_TAILCALL) return enter_wan(ctx, chain_id, in.tagged);
    return ret;
}
