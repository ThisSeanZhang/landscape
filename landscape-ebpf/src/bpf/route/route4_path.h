#ifndef __LD_ROUTE4_PATH_H__
#define __LD_ROUTE4_PATH_H__
#include <vmlinux.h>

#include <bpf/bpf_helpers.h>

#include "base/landscape.h"

#include "route/flow4_maps.h"
#include "route/route4_cache.h"
#include "route/route4_context.h"
#include "route/route4_lan.h"
#include "route/route4_slot.h"
#include "route/route_common.h"

#include "chain/redirect_able.h"
#include "chain/tc_cb.h"
#include "lan/forward.h"
#include "route/flow_match.h"
#include "neigh/neigh_ip4.h"

static __always_inline int tc_route4_lan_redirect_check_in_wan(struct __sk_buff *skb,
                                                               u32 current_l3_offset,
                                                               struct route4_context *context) {
    int ret;
    struct route4_lan_key lan_search_key = {0};
    struct vmac4_key mac_key_search = {0};
    struct vmac_value *mac_value = NULL;

    lan_search_key.prefixlen = 32;
    lan_search_key.addr = context->daddr;

    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &lan_search_key);

    if (likely(lan_info != NULL)) {
        if (lan_info->route_type == ROUTE_TYPE_WAN) {
            if (lan_info->addr == context->daddr) return TC_ACT_UNSPEC;
            // NOTE (suspected bug): WAN-typed entry hit with addr != daddr
            // falls through into the LAN redirect tail below, i.e. F1 will
            // redirect to lan_info->ifindex. F2 (in_lan) and F3
            // (in_wan_egress) both return TC_ACT_OK here instead. Locked as
            // current behaviour by tests test_route4/6_lan_redirect_check_in_wan
            // (WAN-other row). Current WanReachable producers only publish host
            // routes (/32, addr == daddr), so this branch stays dormant;
            // revisit before any dedup refactor.
        }
        // is LAN Packet, redirect to lan
        if (unlikely(lan_info->ifindex == skb->ifindex)) {
            // current iface
            return TC_ACT_UNSPEC;
        }

        if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == context->daddr) {
            return TC_ACT_UNSPEC;
        }

        if (current_l3_offset == 0 && lan_info->has_mac) {
            unsigned char ethhdr[14];
            ethhdr[12] = 0x08;
            ethhdr[13] = 0x00;

            if (bpf_skb_change_head(skb, 14, 0)) return TC_ACT_SHOT;

            if (bpf_skb_store_bytes(skb, 0, ethhdr, sizeof(ethhdr), 0)) return TC_ACT_SHOT;
        }

        bool target_has_mac = lan_info->has_mac;
        if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
            mac_key_search.addr = lan_info->addr;
        } else {
            mac_key_search.addr = context->daddr;
        }

        if (target_has_mac) {
            mac_key_search.ifindex = lan_info->ifindex;
            mac_value = bpf_map_lookup_elem(&ip4_vmac, &mac_key_search);
            if (mac_value) {
                ret = store_mac_v4(skb, mac_value->mac, lan_info->mac_addr);
                if (!ret) {
                    return lan_redirect_member(skb, lan_info->ifindex, lan_info->vid, mac_value);
                }
                ld_from_wan_log("store_mac_v4 err: %d", ret);
            } else {
                ld_from_wan_log("can't find mac, IP: %pI4", &mac_key_search.addr);
            }
        } else {
            return bpf_redirect(lan_info->ifindex, 0);
        }

        struct bpf_redir_neigh param;
        param.nh_family = AF_INET;

        if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
            param.ipv6_nh[0] = lan_info->addr;
        } else {
            param.ipv6_nh[0] = lan_search_key.addr;
        }

        ret = bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
        // ld_from_wan_log("lan_info->ifindex:  %d", lan_info->ifindex);
        // ld_from_wan_log("is_ipv4:  %d", is_ipv4);
        // ld_from_wan_log("bpf_redirect_neigh ip:  %pI6", lan_search_key.addr.in6_u.u6_addr8);
        if (unlikely(ret != 7)) {
            ld_from_wan_log("bpf_redirect_neigh error: %d", ret);
        }
        // ld_from_wan_log("bpf_redirect_neigh result: %d", ret);

        return ret;
    }

    // ld_from_wan_log("lan_info pad: %d", lan_search_key._pad[0]);
    // ld_from_wan_log("lan_info pad: %d", lan_search_key._pad[1]);
    // ld_from_wan_log("lan_info pad: %d", lan_search_key._pad[2]);
    // ld_from_wan_log("lan_info prefixlen: %d", lan_search_key.prefixlen);
    // ld_from_wan_log("lan_info l3_protocol: %d", lan_search_key.l3_protocol);
    // ld_from_wan_log("lan_info ip: %pI4", lan_search_key.addr.in6_u.u6_addr8);

    return TC_ACT_OK;
}

static __always_inline int tc_route4_lan_redirect_check_in_lan(struct __sk_buff *skb,
                                                               u32 current_l3_offset,
                                                               struct route4_context *context,
                                                               u32 lan_ifindex) {
    int ret;
    struct route4_lan_key lan_search_key = {0};
    struct vmac4_key mac_key_search = {0};
    struct vmac_value *mac_value = NULL;

    lan_search_key.prefixlen = 32;
    lan_search_key.addr = context->daddr;

    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &lan_search_key);

    if (lan_info == NULL) {
        return TC_ACT_OK;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        if (lan_info->addr == context->daddr) return TC_ACT_UNSPEC;
        return TC_ACT_OK;
    }

    if (unlikely(lan_info->ifindex == lan_ifindex)) {
        if (lan_info->has_mac && lan_info->addr != 0 && lan_info->addr != context->daddr) {
            mac_key_search.addr = context->daddr;
            mac_key_search.ifindex = lan_info->ifindex;
            mac_value = bpf_map_lookup_elem(&ip4_vmac, &mac_key_search);
            if (mac_value) {
                if (lan_prepare_redirect(skb) != TC_ACT_OK) return TC_ACT_SHOT;
                if (lan_info->vid) {
                    if (store_mac_v4(skb, mac_value->mac, lan_info->mac_addr)) return TC_ACT_SHOT;
                } else if (bpf_skb_store_bytes(skb, 0, &mac_value->mac, 14, 0))
                    return TC_ACT_SHOT;
                return bpf_redirect(lan_info->ifindex, 0);
            }
        }
        return TC_ACT_UNSPEC;
    }

    if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == context->daddr) {
        return TC_ACT_UNSPEC;
    }

    // docker_lan encodes an unmanaged bridge with a present, zero MAC.
    // br_netfilter may already have DNATed a published port before bridge TC.
    // Keep forwarding in the stack so POSTROUTING can confirm conntrack.
    if (lan_info->route_type == ROUTE_TYPE_LAN && !lan_info->vid && lan_info->has_mac &&
        is_zero_mac(lan_info->mac_addr)) {
        return TC_ACT_UNSPEC;
    }

    // Cross-LAN forwarding rewrites the Ethernet header or resolves a neighbour.
    if (lan_prepare_redirect(skb) != TC_ACT_OK) return TC_ACT_SHOT;
    if (current_l3_offset == 0 && lan_info->has_mac) {
        unsigned char ethhdr[14];
        ethhdr[12] = 0x08;
        ethhdr[13] = 0x00;

        if (bpf_skb_change_head(skb, 14, 0)) return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, 0, ethhdr, sizeof(ethhdr), 0)) return TC_ACT_SHOT;
    }

    bool target_has_mac = lan_info->has_mac;
    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        mac_key_search.addr = lan_info->addr;
    } else {
        mac_key_search.addr = context->daddr;
    }

    if (target_has_mac) {
        mac_key_search.ifindex = lan_info->ifindex;
        mac_value = bpf_map_lookup_elem(&ip4_vmac, &mac_key_search);
        if (mac_value) {
            ret = store_mac_v4(skb, mac_value->mac, lan_info->mac_addr);
            if (!ret) return lan_redirect_member(skb, lan_info->ifindex, lan_info->vid, mac_value);
            ld_from_lan_log("store_mac_v4 err: %d", ret);
        } else {
            ld_from_lan_log("can't find mac, IP: %pI4, target ifindex: %d", &mac_key_search.addr,
                            lan_info->ifindex);
        }
    } else {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET;

    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        param.ipv6_nh[0] = lan_info->addr;
    } else {
        param.ipv6_nh[0] = lan_search_key.addr;
    }

    ret = bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
    if (unlikely(ret != 7)) {
        ld_from_lan_log("bpf_redirect_neigh error: %d", ret);
    }

    return ret;
}

// ── tc_route4/6_lan_redirect_check_in_wan_egress: adapted from
// tc_route4/6_lan_redirect_check_in_wan ──

static __always_inline int
tc_route4_lan_redirect_check_in_wan_egress(struct __sk_buff *skb, u32 current_l3_offset,
                                           struct route4_context *context) {
    int ret;
    struct route4_lan_key lan_search_key = {0};
    struct vmac4_key mac_key_search = {0};
    struct vmac_value *mac_value = NULL;

    lan_search_key.prefixlen = 32;
    lan_search_key.addr = context->daddr;

    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &lan_search_key);

    if (lan_info == NULL) return TC_ACT_OK;

    if (lan_info->route_type == ROUTE_TYPE_WAN) return TC_ACT_OK;

    if (unlikely(lan_info->ifindex == skb->ifindex)) return TC_ACT_UNSPEC;

    if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == context->daddr)
        return TC_ACT_UNSPEC;

    if (current_l3_offset == 0 && lan_info->has_mac) {
        unsigned char ethhdr[14];
        ethhdr[12] = 0x08;
        ethhdr[13] = 0x00;

        if (bpf_skb_change_head(skb, 14, 0)) return TC_ACT_SHOT;
        if (bpf_skb_store_bytes(skb, 0, ethhdr, sizeof(ethhdr), 0)) return TC_ACT_SHOT;
    }

    bool target_has_mac = lan_info->has_mac;
    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        mac_key_search.addr = lan_info->addr;
    } else {
        mac_key_search.addr = context->daddr;
    }

    if (target_has_mac) {
        mac_key_search.ifindex = lan_info->ifindex;
        mac_value = bpf_map_lookup_elem(&ip4_vmac, &mac_key_search);
        if (mac_value) {
            ret = store_mac_v4(skb, mac_value->mac, lan_info->mac_addr);
            if (!ret) return lan_redirect_member(skb, lan_info->ifindex, lan_info->vid, mac_value);
            ld_from_wan_log("store_mac_v4 err: %d", ret);
        } else {
            ld_from_wan_log("can't find mac, IP: %pI4, target ifindex: %d", &mac_key_search.addr,
                            lan_info->ifindex);
        }
    } else {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct bpf_redir_neigh param;
    param.nh_family = AF_INET;

    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        param.ipv6_nh[0] = lan_info->addr;
    } else {
        param.ipv6_nh[0] = lan_search_key.addr;
    }

    ret = bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
    if (unlikely(ret != 7)) {
        ld_from_wan_log("bpf_redirect_neigh error: %d", ret);
    }

    return ret;
}

static __always_inline int route4_flow_verdict(struct __sk_buff *skb, u32 current_l3_offset,
                                               const struct route4_context *context,
                                               u32 *init_flow_id_, u8 *qos_out,
                                               bool *force_l2_out) {
    if (force_l2_out) *force_l2_out = false;
    if (qos_out) *qos_out = 0;
    volatile u32 flow_id = *init_flow_id_ & 0xff;
    u8 flow_action;

    if (match_flow_id_v4(skb, current_l3_offset, context->saddr, (u32 *)&flow_id)) {
        return TC_ACT_SHOT;
    }
    const u32 src_flow_id = flow_id;

    volatile u32 flow_mark_action = *init_flow_id_;
    volatile u16 priority = 0xFFFF;
    u8 qos = 0;

    struct flow_ip_trie_key_v4 ip_trie_key = {0};
    ip_trie_key.prefixlen = 32;
    ip_trie_key.addr = context->daddr;

    struct flow_ip_trie_value_v4 *ip_flow_mark_value = NULL;
    void *ip_rules_map = bpf_map_lookup_elem(&flow4_ip_map, &flow_id);
    if (ip_rules_map != NULL) {
        ip_flow_mark_value = bpf_map_lookup_elem(ip_rules_map, &ip_trie_key);
        if (ip_flow_mark_value != NULL) {
            flow_mark_action = ip_flow_mark_value->mark;
            priority = ip_flow_mark_value->priority;
            // `qos` is `QOS_UNSET` (255) when the rule has none configured;
            // only a valid tin class overrides the inherited value.
            if (ip_flow_mark_value->qos >= 1U && ip_flow_mark_value->qos <= 4U)
                qos = ip_flow_mark_value->qos;
            //     ld_log("find ip map mark: %d", flow_mark_action);
            //     ld_log("get_flow_allow_reuse_port: %d",
            //                  get_flow_allow_reuse_port(flow_mark_action));
            // } else {
            //     ld_log("map id: %d", ip_rules_map);
            //     ld_log("flow_id: %d,inner ip map is empty", flow_id);
            //     ld_log("222 ip: %pI4", ip_trie_key.addr);
            //     ld_log("prefixlen: %d", ip_trie_key.prefixlen);
        }
        // } else {
        // ld_log("flow_id: %d, ip map is empty", flow_id);
    }

    struct flow_dns_match_key_v4 key = {0};
    struct flow_dns_match_value_v4 *dns_rule_value = NULL;
    key.addr = context->daddr;

    // 查询 DNS 配置信息，查看是否有转发流的配置
    void *dns_rules_map = bpf_map_lookup_elem(&flow4_dns_map, &flow_id);

    if (dns_rules_map != NULL) {
        dns_rule_value = bpf_map_lookup_elem(dns_rules_map, &key);
        if (dns_rule_value != NULL) {
            if (dns_rule_value->priority <= priority) {
                flow_mark_action = dns_rule_value->mark;
                priority = dns_rule_value->priority;
                if (dns_rule_value->qos >= 1U && dns_rule_value->qos <= 4U)
                    qos = dns_rule_value->qos;
            }
            // ld_log("dns_flow_mark is:%d for: %pI4", flow_mark_action,
            // &cache_key.dst_addr.in6_u.u6_addr32[0]);
            // } else {
            // ld_log("dns_flow_mark is none for: %pI4",
            // &cache_key.dst_addr.in6_u.u6_addr32[0]);
        }
    } else {
        // ld_log("flow_id: %d, dns map is empty", *flow_id_ptr);
    }

    u32 l4_mark = flow_mark_action;
    u16 l4_prio = priority;
    u8 l4_qos = qos;
    if (unlikely(flow_eval_l4_rules(src_flow_id, context->l4_protocol, context->dport,
                                    context->frag_flags, &l4_mark, &l4_prio, &l4_qos,
                                    force_l2_out) == FLOW_L4_EVAL_FRAG_DROP)) {
        return TC_ACT_SHOT;
    }
    flow_mark_action = l4_mark;
    priority = l4_prio;
    qos = l4_qos;

    // ld_log("flow_id %d, flow_mark_action: %u", flow_id, flow_mark_action);
    flow_action = get_flow_action(flow_mark_action);
    // dns_flow_id = get_flow_id(flow_mark_action);
    // ld_log("flow_id %d, flow_action: %d ", flow_id, flow_action);
    if (flow_action == FLOW_KEEP_GOING) {
        // 无动作
        // ld_log("FLOW_KEEP_GOING ip: %pI4", context->daddr.in6_u.u6_addr32);
        flow_mark_action = replace_flow_id(flow_mark_action, flow_id & 0xFF);
    } else if (flow_action == FLOW_DIRECT) {
        // ld_log("FLOW_DIRECT ip: %pI4", context->daddr.in6_u.u6_addr32);
        // RESET Flow ID
        // flow_id = 0;
        flow_mark_action = replace_flow_id(flow_mark_action, 0);
        goto keep_going;
    } else if (flow_action == FLOW_DROP) {
        // ld_log("FLOW_DROP ip: %pI4", context->daddr.in6_u.u6_addr32);
        return TC_ACT_SHOT;
    } else if (flow_action == FLOW_REDIRECT) {
        // ld_log("FLOW_REDIRECT ip: %pI4, flow_id: %d", context->daddr.in6_u.u6_addr32,
        //              dns_flow_id);
        // flow_id = dns_flow_id;
    }

keep_going:
    // if (flow_mark_action != 0) {
    //     ld_log("flow_mark_action value is : %u", flow_mark_action);
    //     ld_log("get_flow_id value is : %u", get_flow_id(flow_mark_action));
    //     ld_log("dst ip: %pI4", context->daddr.in6_u.u6_addr32);
    // }
    *init_flow_id_ = flow_mark_action;
    if (qos_out) *qos_out = qos;
    return TC_ACT_OK;
}

static __always_inline int route4_redirect_by_cached_target(struct __sk_buff *skb,
                                                            u32 current_l3_offset,
                                                            struct route4_cache_value *target) {
    if (target->ifindex == skb->ifindex) {
        return TC_ACT_UNSPEC;
    }

    tc_apply_qos_priority(skb, target->qos);

    if (current_l3_offset == 0 && target->has_mac) {
        if (prepend_dummy_mac(skb, target->is_docker) != 0) {
            return TC_ACT_SHOT;
        }
    }

    return lan_redirect_wan(skb, target->ifindex, target->link_chain_id, target->is_docker,
                            target->mark_value);
}

static __always_inline int route4_search_cache_in_lan(struct __sk_buff *skb,
                                                      const u32 current_l3_offset,
                                                      const struct route4_context *context,
                                                      u32 *flow_mark) {
    struct route4_cache_value target = {0};
    if (!rt_cache_lookup_v4(context->saddr, context->daddr, context->sport, context->dport,
                            context->l4_protocol, &target)) {
        return TC_ACT_OK;
    }

    if (target.is_pinned) {
        if (target.ifindex == 0) {
            return TC_ACT_SHOT;
        }
        if (current_l3_offset == 0 && target.has_mac && prepend_dummy_mac(skb, target.is_docker))
            return TC_ACT_SHOT;
        tc_apply_qos_priority(skb, target.qos);
        return lan_redirect_wan(skb, target.ifindex, target.link_chain_id, false, 0);
    }

    if (target.ifindex != 0) {
        *flow_mark = target.mark_value;
        return route4_redirect_by_cached_target(skb, current_l3_offset, &target);
    }

    return TC_ACT_OK;
}

static __always_inline int route4_set_cache_in_wan(const struct route4_context *context,
                                                   u32 current_l3_offset, u32 ifindex,
                                                   u32 link_chain_id) {
    if (unlikely(context->l4_protocol == 0U)) return TC_ACT_OK;
    rt4_write_entry(context->daddr, context->saddr, context->dport, context->sport,
                    context->l4_protocol, true, true, 0, ifindex, current_l3_offset > 0 ? 1U : 0U,
                    0U, (u16)link_chain_id, true, 0U);
    return TC_ACT_OK;
}

static __always_inline int route4_set_cache_in_lan_checked(const struct route4_context *context,
                                                           u32 flow_mark, u8 qos,
                                                           const struct route4_target_info *picked,
                                                           bool use_l2,
                                                           struct rt_cache_lan_epoch epoch) {
    if (unlikely(use_l2 && context->l4_protocol == 0U)) return TC_ACT_OK;
    bool valid = (picked != NULL && picked->ifindex != 0U);
    rt4_write_entry_checked(context->saddr, context->daddr, context->sport, context->dport,
                            context->l4_protocol, use_l2, false, flow_mark,
                            valid ? picked->ifindex : 0U, valid ? picked->has_mac : 0U,
                            valid ? picked->is_docker : 0U, valid ? picked->link_chain_id : 0U,
                            valid, qos, epoch.lan_gen, epoch.rule_seq);
    return TC_ACT_OK;
}

static __always_inline int route4_set_cache_in_lan(const struct route4_context *context,
                                                   u32 flow_mark, u8 qos,
                                                   const struct route4_target_info *picked,
                                                   bool use_l2) {
    struct rt_cache_lan_epoch unchecked = {0U, 0U};
    return route4_set_cache_in_lan_checked(context, flow_mark, qos, picked, use_l2, unchecked);
}

#endif /* __LD_ROUTE4_PATH_H__ */
