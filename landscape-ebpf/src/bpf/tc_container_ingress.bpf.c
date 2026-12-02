// SPDX-License-Identifier: GPL-2.0-or-later
#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include "base/landscape.h"
#include "neigh/neigh_ip4.h"
#include "neigh/neigh_ip6.h"
#include "route/route4_lan.h"
#include "route/route6_lan.h"

char LICENSE[] SEC("license") = "GPL";

#define PACKET_HOST 0
#define ETH_HLEN_BYTES 14U

// Host master bridge ifindex of the container's peer veth (0 when unbridged).
// Packets originating from or destined to this bridge subnet stay on the host
// bridge/conntrack path so container-to-host services, same-bridge L2 traffic,
// and host `-p` port-mapping reverse-DNAT remain intact.
const volatile u32 container_bridge_ifindex = 0;

static __always_inline int handle_container_ipv4(struct __sk_buff *skb) {
    struct iphdr iph = {0};
    if (bpf_skb_load_bytes(skb, ETH_HLEN_BYTES, &iph, sizeof(iph)) != 0) {
        return TC_ACT_UNSPEC;
    }
    if (iph.version != 4 || iph.ihl < 5) {
        return TC_ACT_UNSPEC;
    }
    if (unlikely(iph.saddr == 0 || is_broadcast_ip4(iph.daddr))) {
        return TC_ACT_UNSPEC;
    }

    struct route4_lan_key dst_key = {
        .prefixlen = 32,
        .addr = iph.daddr,
    };
    struct route4_lan_info *lan_info = bpf_map_lookup_elem(&rt4_lan_map, &dst_key);
    if (lan_info == NULL) {
        return TC_ACT_UNSPEC;
    }

    // Only redirect toward LAN / LAN-nexthop destinations, never WAN routes.
    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        return TC_ACT_UNSPEC;
    }
    // Never loop back onto the ingress veth or the container's own bridge.
    if (lan_info->ifindex == skb->ingress_ifindex) {
        return TC_ACT_UNSPEC;
    }
    if (container_bridge_ifindex != 0 && lan_info->ifindex == container_bridge_ifindex) {
        return TC_ACT_UNSPEC;
    }
    // Packets addressed to the router's own LAN address must reach host INPUT.
    if (lan_info->route_type == ROUTE_TYPE_LAN && lan_info->addr == iph.daddr) {
        return TC_ACT_UNSPEC;
    }

    // Keep container-subnet source packets on the host bridge/conntrack stack
    // so host-side `-p` DNAT reverse-translation and cross-bridge isolation
    // rules remain intact. Non-container source traffic (TPROXY/TUN return
    // packets) is redirected to any matching LAN route in `rt4_lan_map`
    // (including other managed subnets whose clients are steered into this
    // container).
    if (container_bridge_ifindex != 0) {
        struct route4_lan_key src_key = {
            .prefixlen = 32,
            .addr = iph.saddr,
        };
        struct route4_lan_info *src_info = bpf_map_lookup_elem(&rt4_lan_map, &src_key);
        if (src_info != NULL && src_info->route_type == ROUTE_TYPE_LAN &&
            src_info->ifindex == container_bridge_ifindex) {
            return TC_ACT_UNSPEC;
        }
    }

    (void)bpf_skb_change_type(skb, PACKET_HOST);

    if (!lan_info->has_mac) {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct mac_key_v4 mac_key = {
        .addr = (lan_info->route_type == ROUTE_TYPE_NEXTHOP) ? lan_info->addr : iph.daddr,
    };
    struct mac_value_v4 *mac_value = bpf_map_lookup_elem(&ip_mac_v4, &mac_key);
    if (mac_value != NULL) {
        if (store_mac_v4(skb, mac_value->mac, lan_info->mac_addr) == 0) {
            return bpf_redirect(lan_info->ifindex, 0);
        }
    }

    struct bpf_redir_neigh param = {0};
    param.nh_family = AF_INET;
    param.ipv6_nh[0] = mac_key.addr;
    return bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
}

static __always_inline int handle_container_ipv6(struct __sk_buff *skb) {
    struct ipv6hdr ip6h = {0};
    if (bpf_skb_load_bytes(skb, ETH_HLEN_BYTES, &ip6h, sizeof(ip6h)) != 0) {
        return TC_ACT_UNSPEC;
    }
    if (ip6h.version != 6) {
        return TC_ACT_UNSPEC;
    }
    if (unlikely(ip_addr_is_zero_in6(&ip6h.saddr) || ip_addr_is_zero_in6(&ip6h.daddr) ||
                 is_broadcast_ip6(ip6h.daddr.in6_u.u6_addr8))) {
        return TC_ACT_UNSPEC;
    }

    struct route6_lan_key dst_key = {.prefixlen = 128};
    COPY_ADDR_FROM(dst_key.addr.in6_u.u6_addr8, ip6h.daddr.in6_u.u6_addr8);
    struct route6_lan_info *lan_info = bpf_map_lookup_elem(&rt6_lan_map, &dst_key);
    if (lan_info == NULL) {
        return TC_ACT_UNSPEC;
    }

    if (lan_info->route_type == ROUTE_TYPE_WAN) {
        return TC_ACT_UNSPEC;
    }
    if (lan_info->ifindex == skb->ingress_ifindex) {
        return TC_ACT_UNSPEC;
    }
    if (container_bridge_ifindex != 0 && lan_info->ifindex == container_bridge_ifindex) {
        return TC_ACT_UNSPEC;
    }
    if (lan_info->route_type == ROUTE_TYPE_LAN && ip_addr_equal_in6(&lan_info->addr, &ip6h.daddr)) {
        return TC_ACT_UNSPEC;
    }

    if (container_bridge_ifindex != 0) {
        struct route6_lan_key src_key = {.prefixlen = 128};
        COPY_ADDR_FROM(src_key.addr.in6_u.u6_addr8, ip6h.saddr.in6_u.u6_addr8);
        struct route6_lan_info *src_info = bpf_map_lookup_elem(&rt6_lan_map, &src_key);
        if (src_info != NULL && src_info->route_type == ROUTE_TYPE_LAN &&
            src_info->ifindex == container_bridge_ifindex) {
            return TC_ACT_UNSPEC;
        }
    }

    (void)bpf_skb_change_type(skb, PACKET_HOST);

    if (!lan_info->has_mac) {
        return bpf_redirect(lan_info->ifindex, 0);
    }

    struct mac_key_v6 mac_key = {0};
    if (unlikely(lan_info->route_type == ROUTE_TYPE_NEXTHOP)) {
        COPY_ADDR_FROM(mac_key.addr.in6_u.u6_addr32, lan_info->addr.in6_u.u6_addr32);
    } else {
        COPY_ADDR_FROM(mac_key.addr.in6_u.u6_addr32, ip6h.daddr.in6_u.u6_addr32);
    }

    struct mac_value_v6 *mac_value = bpf_map_lookup_elem(&ip_mac_v6, &mac_key);
    if (mac_value != NULL) {
        if (store_mac_v6(skb, mac_value->mac, lan_info->mac_addr) == 0) {
            return bpf_redirect(lan_info->ifindex, 0);
        }
    }

    struct bpf_redir_neigh param = {0};
    param.nh_family = AF_INET6;
    COPY_ADDR_FROM(param.ipv6_nh, mac_key.addr.in6_u.u6_addr32);
    return bpf_redirect_neigh(lan_info->ifindex, &param, sizeof(param), 0);
}

SEC("tc/ingress")
int tc_container_ingress(struct __sk_buff *skb) {
    // Never interfere with VLAN-tagged frames.
    if (unlikely(skb->vlan_present)) {
        return TC_ACT_UNSPEC;
    }

    struct ethhdr eth = {0};
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) != 0) {
        return TC_ACT_UNSPEC;
    }

    // Pass all broadcast and multicast L2 frames (ARP, NDP, mDNS, STP, etc.).
    if (unlikely(eth.h_dest[0] & 1)) {
        return TC_ACT_UNSPEC;
    }

    if (eth.h_proto == ETH_IPV4) {
        return handle_container_ipv4(skb);
    }
    if (eth.h_proto == ETH_IPV6) {
        return handle_container_ipv6(skb);
    }

    return TC_ACT_UNSPEC;
}
