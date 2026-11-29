//! Off-link Ethernet fixtures. Keep ingress, neighbour and confirmed headers distinct.
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

use landscape_common::net::MacAddr;
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use zerocopy::IntoBytes;

use super::{simple_ipv4_tcp, simple_ipv6_tcp_syn};
use crate::maps::{
    RouteTargetBank,
    route::{
        cache::{LAN_CACHE, RouteCache, WAN_CACHE},
        seed_flow_targets_v4, seed_flow_targets_v6,
    },
};
use crate::tests::helper::map::{insert_ip_mac_v4, insert_ip_mac_v6};
use landscape_common::sys_service::route_service::{RouteTargetInfo, WanRouteTarget};

pub(super) const WAN4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
pub(super) const GW4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub(super) const GW6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
pub(super) const NEIGH_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x11];
pub(super) const NEIGH_DEV_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x12];
pub(super) const CONFIRMED_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x21];
pub(super) const WAN_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x22];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}

enum RouteEndpoint {
    V4(Ipv4Addr, Ipv4Addr),
    V6(Ipv6Addr, Ipv6Addr),
}

pub(super) struct RouteCase {
    endpoint: RouteEndpoint,
    pub(super) packet: Vec<u8>,
    route_cache: std::sync::Arc<RouteCache>,
    slots: MapHandle,
}

impl RouteCase {
    pub(super) fn reuse_cache(
        &self,
        ctrl: &mut libbpf_rs::OpenMapMut<'_>,
        arena: &mut libbpf_rs::OpenMapMut<'_>,
    ) {
        self.route_cache.reuse_maps(ctrl, arena).expect("reuse test RouteCache");
    }

    pub(super) fn cached_ifindex(&self) -> Option<u32> {
        match self.endpoint {
            RouteEndpoint::V4(src, dst) => {
                self.route_cache.lookup_v4(Some(LAN_CACHE), src, dst).map(|v| v.ifindex)
            }
            RouteEndpoint::V6(src, dst) => {
                self.route_cache.lookup_v6(Some(LAN_CACHE), src, dst).map(|v| v.ifindex)
            }
        }
    }

    pub(super) fn clear_cache(&self) {
        self.route_cache.invalidate_lan();
    }

    /// Reuse the same target and address pair, but leave only the reverse path in the map.
    pub(super) fn use_reverse_cache(&self) {
        match self.endpoint {
            RouteEndpoint::V4(src, dst) => {
                let target = self
                    .route_cache
                    .lookup_v4(Some(LAN_CACHE), src, dst)
                    .expect("LAN cache entry missing before use_reverse_cache");
                self.route_cache.put_v4_l2(WAN_CACHE, src, dst, 12345, 443, 6, target);
            }
            RouteEndpoint::V6(src, dst) => {
                let target = self
                    .route_cache
                    .lookup_v6(Some(LAN_CACHE), src, dst)
                    .expect("LAN cache entry missing before use_reverse_cache");
                self.route_cache.put_v6_l2(WAN_CACHE, src, dst, 12345, 443, 6, target);
            }
        }
        self.clear_cache();
    }

    /// After removing the slot, only a cache hit can reach the WAN root.
    pub(super) fn remove_slot(&self) {
        let bank = RouteTargetBank::default();
        self.slots.update(&0u32.to_ne_bytes(), bank.as_bytes(), MapFlags::ANY).unwrap();
    }
}

/// These neighbour maps aren't pinned by name; the production loader explicitly reuses them.
pub(super) fn reuse_route_neighbours(
    open: &mut crate::skel::xdp_lan_route::OpenXdpLanRouteSkel<'_>,
    pin: &Path,
) {
    let paths = crate::LandscapeMapPath::from_root(pin);
    crate::landscape::pin_and_reuse_map(&mut open.maps.ip_mac_v4, &paths.ip_mac_v4).unwrap();
    crate::landscape::pin_and_reuse_map(&mut open.maps.ip_mac_v6, &paths.ip_mac_v6).unwrap();
}

pub(super) fn seed_route(
    pin: &Path,
    family: Family,
    ifindex: u32,
    link_chain_id: u16,
) -> RouteCase {
    let maps = crate::tests::init_shared_maps_for_test(pin);
    let paths = crate::LandscapeMapPath::from_root(pin);
    let neigh = MacAddr::from(NEIGH_MAC);
    let dev = MacAddr::from(NEIGH_DEV_MAC);
    match family {
        Family::V4 => {
            let src = Ipv4Addr::new(10, 0, 0, 1);
            let dst = Ipv4Addr::new(203, 0, 113, 9);
            let mut info =
                RouteTargetInfo::dummy(ifindex, "", std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            info.mac = Some(MacAddr::from(NEIGH_MAC));
            let target = WanRouteTarget::link(link_chain_id, info);
            seed_flow_targets_v4(&maps.rt4_flow_target_map, 0, &[(target, 1)]);
            insert_ip_mac_v4(
                &MapHandle::from_pinned_path(&paths.ip_mac_v4).unwrap(),
                GW4,
                neigh,
                dev,
                ifindex,
            );
            RouteCase {
                endpoint: RouteEndpoint::V4(src, dst),
                packet: simple_ipv4_tcp(src, dst),
                route_cache: maps.route_cache,
                slots: maps.rt4_flow_target_map,
            }
        }
        Family::V6 => {
            let src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
            let dst = Ipv6Addr::new(0x2001, 0xdb8, 0x113, 0, 0, 0, 0, 9);
            let mut info =
                RouteTargetInfo::dummy(ifindex, "", std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            info.mac = Some(MacAddr::from(NEIGH_MAC));
            let target = WanRouteTarget::link(link_chain_id, info);
            seed_flow_targets_v6(&maps.rt6_flow_target_map, 0, &[(target, 1)]);
            insert_ip_mac_v6(
                &MapHandle::from_pinned_path(&paths.ip_mac_v6).unwrap(),
                GW6,
                neigh,
                dev,
                ifindex,
            );
            RouteCase {
                endpoint: RouteEndpoint::V6(src, dst),
                packet: simple_ipv6_tcp_syn(src, dst),
                route_cache: maps.route_cache,
                slots: maps.rt6_flow_target_map,
            }
        }
    }
}
