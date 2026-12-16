//! LAN prefix route maps (`rt4/6_lan_map`): add/del entries in Reachable /
//! NextHop / WanReachable modes, invalidating the LAN verdict cache on change.

use std::path::Path;

use landscape_common::route::LanRouteInfo;
use libbpf_rs::{MapCore, MapFlags};
use zerocopy::IntoBytes;

use super::cache::RouteCache;
use crate::maps::{LandscapeMapPath, Route4LanInfo, Route4LanKey, Route6LanInfo, Route6LanKey};
const ROUTE_TYPE_LAN: u8 = 0;
const ROUTE_TYPE_NEXTHOP: u8 = 1;
const ROUTE_TYPE_WAN: u8 = 2;

/// Open a pinned map, logging (instead of panicking) when it is missing.
fn open_pinned_map(path: &Path) -> Option<libbpf_rs::MapHandle> {
    match libbpf_rs::MapHandle::from_pinned_path(path) {
        Ok(map) => Some(map),
        Err(e) => {
            tracing::error!("open pinned map {} failed: {e}", path.display());
            None
        }
    }
}

pub fn add_lan_route(paths: &LandscapeMapPath, route_cache: &RouteCache, lan_info: LanRouteInfo) {
    let (Some(rt4_lan_map), Some(rt6_lan_map)) =
        (open_pinned_map(&paths.rt4_lan_map), open_pinned_map(&paths.rt6_lan_map))
    else {
        tracing::error!("skip lan route add: {lan_info:?}");
        return;
    };

    if add_lan_route_with_maps(&rt4_lan_map, &rt6_lan_map, &lan_info) {
        route_cache.invalidate_lan();
    }
}

pub(crate) fn add_lan_route_with_maps<T, U>(
    rt4_lan_map: &T,
    rt6_lan_map: &U,
    lan_info: &LanRouteInfo,
) -> bool
where
    T: MapCore,
    U: MapCore,
{
    let changed_v4 = add_lan_route_inner_v4(rt4_lan_map, lan_info);
    let changed_v6 = add_lan_route_inner_v6(rt6_lan_map, lan_info);

    changed_v4 || changed_v6
}

pub(crate) fn add_lan_route_inner_v4<T>(rt_lan_map: &T, lan_info: &LanRouteInfo) -> bool
where
    T: MapCore,
{
    let mut key = Route4LanKey::default();
    let mut value = Route4LanInfo::default();

    key.prefixlen = lan_info.prefix as u32;
    match lan_info.iface_ip {
        std::net::IpAddr::V4(ipv4_addr) => {
            key.addr = ipv4_addr.to_bits().to_be();
            value.addr = ipv4_addr.to_bits().to_be();
        }
        std::net::IpAddr::V6(_) => {
            return false;
        }
    }
    let key = key.as_bytes();

    value.ifindex = lan_info.ifindex;
    value.vid = lan_info.vid.unwrap_or_default();
    if let Some(mac) = lan_info.mac {
        value.mac_addr = mac.octets();
        value.has_mac = true;
    } else {
        value.has_mac = false;
    }

    match &lan_info.mode {
        landscape_common::route::LanRouteMode::Reachable => {
            value.route_type = ROUTE_TYPE_LAN;
        }
        landscape_common::route::LanRouteMode::NextHop { next_hop_ip } => {
            value.route_type = ROUTE_TYPE_NEXTHOP;

            match next_hop_ip {
                std::net::IpAddr::V4(ipv4_addr) => {
                    value.addr = ipv4_addr.to_bits().to_be();
                }
                std::net::IpAddr::V6(_) => {
                    return false;
                }
            }
        }
        landscape_common::route::LanRouteMode::WanReachable => {
            value.route_type = ROUTE_TYPE_WAN;
        }
    }

    let value = value.as_bytes();

    if let Ok(Some(existing)) = rt_lan_map.lookup(key, MapFlags::ANY)
        && existing.as_slice() == value
    {
        return false;
    }

    if let Err(e) = rt_lan_map.update(key, value, MapFlags::ANY) {
        tracing::error!("add lan config error:{e:?}");
        return false;
    }

    true
}

pub(crate) fn add_lan_route_inner_v6<T>(rt_lan_map: &T, lan_info: &LanRouteInfo) -> bool
where
    T: MapCore,
{
    let mut key = Route6LanKey::default();
    let mut value = Route6LanInfo::default();

    key.prefixlen = lan_info.prefix as u32;
    match lan_info.iface_ip {
        std::net::IpAddr::V4(_) => {
            return false;
        }
        std::net::IpAddr::V6(ipv6_addr) => {
            key.addr = ipv6_addr.to_bits().to_be_bytes();
            value.addr = ipv6_addr.to_bits().to_be_bytes();
        }
    }
    let key = key.as_bytes();

    value.ifindex = lan_info.ifindex;
    value.vid = lan_info.vid.unwrap_or_default();
    if let Some(mac) = lan_info.mac {
        value.mac_addr = mac.octets();
        value.has_mac = true;
    } else {
        value.has_mac = false;
    }

    match &lan_info.mode {
        landscape_common::route::LanRouteMode::Reachable => {
            value.route_type = ROUTE_TYPE_LAN;
        }
        landscape_common::route::LanRouteMode::NextHop { next_hop_ip } => {
            value.route_type = ROUTE_TYPE_NEXTHOP;

            match next_hop_ip {
                std::net::IpAddr::V4(_) => {
                    return false;
                }
                std::net::IpAddr::V6(ipv6_addr) => {
                    value.addr = ipv6_addr.to_bits().to_be_bytes();
                }
            }
        }
        landscape_common::route::LanRouteMode::WanReachable => {
            value.route_type = ROUTE_TYPE_WAN;
        }
    }

    let value = value.as_bytes();

    if let Ok(Some(existing)) = rt_lan_map.lookup(key, MapFlags::ANY)
        && existing.as_slice() == value
    {
        return false;
    }

    if let Err(e) = rt_lan_map.update(key, value, MapFlags::ANY) {
        tracing::error!("add lan config error:{e:?}");
        return false;
    }

    true
}

pub fn del_lan_route(paths: &LandscapeMapPath, lan_info: LanRouteInfo) {
    let (Some(rt4_lan_map), Some(rt6_lan_map)) =
        (open_pinned_map(&paths.rt4_lan_map), open_pinned_map(&paths.rt6_lan_map))
    else {
        tracing::error!("skip lan route del: {lan_info:?}");
        return;
    };

    let _ = del_lan_route_with_maps(&rt4_lan_map, &rt6_lan_map, &lan_info);
}

pub(crate) fn del_lan_route_with_maps<T, U>(
    rt4_lan_map: &T,
    rt6_lan_map: &U,
    lan_info: &LanRouteInfo,
) -> bool
where
    T: MapCore,
    U: MapCore,
{
    let changed_v4 = del_lan_route_inner_v4(rt4_lan_map, lan_info);
    let changed_v6 = del_lan_route_inner_v6(rt6_lan_map, lan_info);

    changed_v4 || changed_v6
}

#[allow(clippy::field_reassign_with_default)]
pub(crate) fn del_lan_route_inner_v4<T>(rt_lan_map: &T, lan_info: &LanRouteInfo) -> bool
where
    T: MapCore,
{
    let mut key = Route4LanKey::default();
    key.prefixlen = lan_info.prefix as u32;
    match lan_info.iface_ip {
        std::net::IpAddr::V4(ipv4_addr) => {
            key.addr = ipv4_addr.to_bits().to_be();
        }
        std::net::IpAddr::V6(_) => {
            return false;
        }
    }
    let key = key.as_bytes();

    match rt_lan_map.lookup(key, MapFlags::ANY) {
        Ok(Some(_)) => {}
        Ok(None) => return false,
        Err(e) => {
            tracing::error!("lookup lan config before delete error:{e:?}");
            return false;
        }
    }

    if let Err(e) = rt_lan_map.delete(key) {
        tracing::error!("del lan config error:{e:?}");
        return false;
    }

    true
}

#[allow(clippy::field_reassign_with_default)]
pub(crate) fn del_lan_route_inner_v6<T>(rt_lan_map: &T, lan_info: &LanRouteInfo) -> bool
where
    T: MapCore,
{
    let mut key = Route6LanKey::default();
    key.prefixlen = lan_info.prefix as u32;
    match lan_info.iface_ip {
        std::net::IpAddr::V4(_) => {
            return false;
        }
        std::net::IpAddr::V6(ipv6_addr) => {
            key.addr = ipv6_addr.to_bits().to_be_bytes();
        }
    }
    let key = key.as_bytes();

    match rt_lan_map.lookup(key, MapFlags::ANY) {
        Ok(Some(_)) => {}
        Ok(None) => return false,
        Err(e) => {
            tracing::error!("lookup lan config before delete error:{e:?}");
            return false;
        }
    }

    if let Err(e) = rt_lan_map.delete(key) {
        tracing::error!("del lan config error:{e:?}");
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use landscape_common::route::LanRouteMode;
    use zerocopy::FromBytes;

    use super::*;
    use crate::maps::create_map_handle;
    use crate::maps::route::{
        RT4_LAN_MAP_SPEC, RT6_LAN_MAP_SPEC,
        types::{Route4LanInfoRaw, Route6LanInfoRaw},
    };

    #[test]
    fn ipv4_lan_vid_updates_in_place_and_clears_for_unmanaged_routes() {
        let map = create_map_handle(&RT4_LAN_MAP_SPEC).unwrap();
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        let mut route = LanRouteInfo {
            vid: Some(4094),
            ifindex: 23,
            iface_name: "ld_sw.4094".into(),
            iface_ip: ip.into(),
            mac: Some([2, 0, 0, 0, 0, 1].into()),
            prefix: 24,
            mode: LanRouteMode::Reachable,
        };
        let key = Route4LanKey {
            prefixlen: 32,
            addr: Ipv4Addr::new(192, 168, 1, 42).to_bits().to_be(),
        };
        let lookup = || {
            let bytes = map.lookup(key.as_bytes(), MapFlags::ANY).unwrap().unwrap();
            Route4LanInfoRaw::read_from_bytes(&bytes).unwrap()
        };
        assert!(add_lan_route_inner_v4(&map, &route));
        assert_eq!(lookup().vid, 4094);
        assert!(!add_lan_route_inner_v4(&map, &route));
        route.vid = Some(7);
        assert!(add_lan_route_inner_v4(&map, &route));
        assert_eq!(lookup().vid, 7);
        assert_eq!(lookup().ifindex, 23);
        let docker = LanRouteInfo::docker_lan(42, "docker0", ip.into(), 24);
        assert!(add_lan_route_inner_v4(&map, &docker));
        assert_eq!(lookup().vid, 0);
    }

    #[test]
    fn ipv6_pd_routes_scope_identical_link_local_next_hops_by_destination_lan() {
        let map = create_map_handle(&RT6_LAN_MAP_SPEC).unwrap();
        let hop: Ipv6Addr = "fe80::1".parse().unwrap();
        for vid in [10, 20] {
            let subnet = Ipv6Addr::new(0x2001, 0xdb8, vid, 0, 0, 0, 0, 0);
            let route = LanRouteInfo {
                vid: Some(vid),
                ifindex: 100 + u32::from(vid),
                iface_name: format!("ld_sw.{vid}"),
                iface_ip: subnet.into(),
                mac: None,
                prefix: 56,
                mode: LanRouteMode::NextHop { next_hop_ip: hop.into() },
            };
            assert!(add_lan_route_inner_v6(&map, &route));
        }
        for vid in [10, 20] {
            let dst = Ipv6Addr::new(0x2001, 0xdb8, vid, 1, 0, 0, 0, 42);
            let key = Route6LanKey { prefixlen: 128, addr: dst.octets() };
            let bytes = map.lookup(key.as_bytes(), MapFlags::ANY).unwrap().unwrap();
            let info = Route6LanInfoRaw::read_from_bytes(&bytes).unwrap();
            assert_eq!(info.route_type, ROUTE_TYPE_NEXTHOP);
            assert_eq!(info.ifindex, 100 + u32::from(vid));
            assert_eq!(info.addr, hop.octets());
            assert_eq!(info.vid, vid);
        }
    }
}
