#ifndef __LD_NAT6_MAP_OPS_H__
#define __LD_NAT6_MAP_OPS_H__

#include "nat/nat_common.h"
#include "nat/nat6_static.h"

static __always_inline int nat6_l4_checksum(u32 l4_offset, u8 l4_protocol,
                                            u32 *l4_checksum_offset) {
    if (l4_protocol == IPPROTO_TCP) {
        *l4_checksum_offset = l4_offset + offsetof(struct tcphdr, check);
    } else if (l4_protocol == IPPROTO_UDP) {
        *l4_checksum_offset = l4_offset + offsetof(struct udphdr, check);
    } else if (l4_protocol == IPPROTO_ICMPV6) {
        *l4_checksum_offset = l4_offset + offsetof(struct icmp6hdr, icmp6_cksum);
    } else {
        return NAT_OP_ERR;
    }
    return NAT_OP_OK;
}

static __always_inline bool
nat6_static_needs_prefix_replace(const struct static_nat6_mapping_value *value) {
    return value->lan_prefix[0] != 0 || value->lan_prefix[1] != 0 || value->lan_prefix[2] != 0 ||
           value->lan_prefix[3] != 0 || value->lan_prefix[4] != 0 || value->lan_prefix[5] != 0 ||
           value->lan_prefix[6] != 0 || value->lan_prefix[7] != 0;
}

enum nat6_egress_static_result {
    NAT6_EGRESS_STATIC_MISS = 0,
    NAT6_EGRESS_STATIC_MATCH = 1,
    NAT6_EGRESS_STATIC_CONFLICT = 2,
};

static __always_inline enum nat6_egress_static_result
nat6_eval_egress_static_entry(const struct static_nat6_mapping_value *value, __be64 src_prefix,
                              __be64 wan_prefix, u64 npt_mask) {
    if (!nat6_static_needs_prefix_replace(value)) {
        if ((src_prefix & ~npt_mask) == (wan_prefix & ~npt_mask)) {
            return NAT6_EGRESS_STATIC_MATCH;
        }
        /*
         * A zero-prefix static rule matches every subnet under
         * `wan_prefix & ~npt_mask` on ingress (router-local and delegated PD
         * GUAs). Any non-WAN-prefix host with the same (proto, port, suffix)
         * would NPTv6-translate into `wan_prefix & ~npt_mask` regardless of
         * its low subnet nibble and could squat the static slot before a CT is
         * created; reject all non-matching prefixes unconditionally.
         */
        return NAT6_EGRESS_STATIC_CONFLICT;
    }

    __be64 lan_prefix;
    __builtin_memcpy(&lan_prefix, value->lan_prefix, sizeof(lan_prefix));
    if (src_prefix == lan_prefix) {
        return NAT6_EGRESS_STATIC_MATCH;
    }

    /*
     * A different LAN subnet whose low subnet bits produce the same
     * nat6_timer_key.id_byte would collide with this static rule's CT slot
     * and hijack inbound WAN traffic if allowed to fall through to dynamic NAT6.
     */
    u8 npt_id_mask = (u8)(npt_mask >> 56);
    u8 src_id_byte = (u8)bpf_be64_to_cpu(src_prefix) & npt_id_mask;
    if (src_id_byte == (value->lan_prefix[7] & npt_id_mask)) {
        return NAT6_EGRESS_STATIC_CONFLICT;
    }
    return NAT6_EGRESS_STATIC_MISS;
}

static __always_inline bool
nat6_ingress_static_matches_dst(const struct static_nat6_mapping_value *value, __be64 dst_prefix,
                                __be64 wan_prefix, u64 npt_mask) {
    if (!nat6_static_needs_prefix_replace(value)) {
        return (dst_prefix & ~npt_mask) == (wan_prefix & ~npt_mask);
    }

    __be64 lan_prefix;
    __builtin_memcpy(&lan_prefix, value->lan_prefix, sizeof(lan_prefix));
    __be64 expected_wan_prefix = (lan_prefix & npt_mask) | (wan_prefix & ~npt_mask);
    return dst_prefix == expected_wan_prefix;
}

static __always_inline enum nat6_egress_static_result
nat6_lookup_egress_static(const struct nat6_mapping_key *local, __be64 src_prefix,
                          __be64 wan_prefix, u64 npt_mask,
                          struct static_nat6_mapping_value **value_out) {
    struct static_nat6_mapping_key key = {.l4_protocol = local->l4_protocol,
                                          .port = local->client_port};
    COPY_ADDR_FROM(key.ip_suffix, local->client_suffix);
    *value_out = NULL;

    struct static_nat6_mapping_value *rule = bpf_map_lookup_elem(&nat6_static_map, &key);
    if (rule) {
        enum nat6_egress_static_result res =
            nat6_eval_egress_static_entry(rule, src_prefix, wan_prefix, npt_mask);
        if (res == NAT6_EGRESS_STATIC_MATCH) {
            *value_out = rule;
            return res;
        }
        if (res == NAT6_EGRESS_STATIC_CONFLICT) {
            return res;
        }
    }

    key.port = 0;
    rule = bpf_map_lookup_elem(&nat6_static_map, &key);
    if (!rule) return NAT6_EGRESS_STATIC_MISS;

    enum nat6_egress_static_result res =
        nat6_eval_egress_static_entry(rule, src_prefix, wan_prefix, npt_mask);
    if (res == NAT6_EGRESS_STATIC_MATCH) {
        *value_out = rule;
    }
    return res;
}

static __always_inline struct static_nat6_mapping_value *
nat6_lookup_ingress_static(const struct nat6_mapping_key *local, __be64 dst_prefix,
                           __be64 wan_prefix, u64 npt_mask) {
    struct static_nat6_mapping_key key = {.l4_protocol = local->l4_protocol,
                                          .port = local->client_port};
    COPY_ADDR_FROM(key.ip_suffix, local->client_suffix);
    struct static_nat6_mapping_value *rule = bpf_map_lookup_elem(&nat6_static_map, &key);
    if (rule && nat6_ingress_static_matches_dst(rule, dst_prefix, wan_prefix, npt_mask)) {
        return rule;
    }
    key.port = 0;
    rule = bpf_map_lookup_elem(&nat6_static_map, &key);
    if (rule && nat6_ingress_static_matches_dst(rule, dst_prefix, wan_prefix, npt_mask)) {
        return rule;
    }
    return NULL;
}

#endif /* __LD_NAT6_MAP_OPS_H__ */
