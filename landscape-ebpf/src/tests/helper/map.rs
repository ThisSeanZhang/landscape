#![cfg_attr(not(feature = "bpf-test"), allow(unused_imports))]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use landscape_common::domain::flow::mark::{FlowMark, FlowMarkAction, MarkType, SocketMark};
use landscape_common::net::MacAddr;
use landscape_common::route::RouteTargetKind;
use libbpf_rs::{MapCore, MapFlags, MapHandle};

use crate::maps::{
    Route4CacheKey, Route4CacheValue, Route4LanInfo, Route4LanKey, Route6CacheKey,
    Route6CacheValue, Route6LanInfo, Route6LanKey, Vmac4Key, Vmac6Key, VmacValue,
    flow::types::FlowMatchKey,
    route::cache::{
        RouteCache, ensure_skel_cache_ready, lookup_skel_cache_v4, lookup_skel_cache_v4_l2,
        lookup_skel_cache_v6, lookup_skel_cache_v6_l2, put_skel_cache_v4, put_skel_cache_v4_l2,
        put_skel_cache_v6, put_skel_cache_v6_l2,
    },
};

pub(crate) use crate::maps::route::cache::{LAN_CACHE, WAN_CACHE};

pub(crate) trait RouteCacheMaps {
    fn ensure_ready(&self);
    fn put_v4(&self, cache_type: u32, local: Ipv4Addr, remote: Ipv4Addr, val: Route4CacheValue);
    fn put_v6(&self, cache_type: u32, local: Ipv6Addr, remote: Ipv6Addr, val: Route6CacheValue);
    #[allow(clippy::too_many_arguments)]
    fn put_v4_l2(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route4CacheValue,
    );
    #[allow(clippy::too_many_arguments)]
    fn put_v6_l2(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route6CacheValue,
    );
    fn lookup_v4(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> Option<Route4CacheValue>;
    fn lookup_v6(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
    ) -> Option<Route6CacheValue>;
    fn lookup_v4_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route4CacheValue>;
    fn lookup_v6_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route6CacheValue>;
}

impl RouteCacheMaps for RouteCache {
    fn ensure_ready(&self) {}

    fn put_v4(&self, cache_type: u32, local: Ipv4Addr, remote: Ipv4Addr, val: Route4CacheValue) {
        RouteCache::put_v4(self, cache_type, local, remote, val);
    }

    fn put_v6(&self, cache_type: u32, local: Ipv6Addr, remote: Ipv6Addr, val: Route6CacheValue) {
        RouteCache::put_v6(self, cache_type, local, remote, val);
    }

    fn put_v4_l2(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route4CacheValue,
    ) {
        RouteCache::put_v4_l2(self, cache_type, local, remote, local_port, remote_port, proto, val);
    }

    fn put_v6_l2(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route6CacheValue,
    ) {
        RouteCache::put_v6_l2(self, cache_type, local, remote, local_port, remote_port, proto, val);
    }

    fn lookup_v4(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> Option<Route4CacheValue> {
        RouteCache::lookup_v4(self, Some(cache_type), local, remote)
    }

    fn lookup_v6(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
    ) -> Option<Route6CacheValue> {
        RouteCache::lookup_v6(self, Some(cache_type), local, remote)
    }

    fn lookup_v4_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route4CacheValue> {
        RouteCache::lookup_v4_l2(
            self,
            filter_cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
        )
    }

    fn lookup_v6_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route6CacheValue> {
        RouteCache::lookup_v6_l2(
            self,
            filter_cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
        )
    }
}

impl RouteCacheMaps for TestSharedMaps {
    fn ensure_ready(&self) {}

    fn put_v4(&self, cache_type: u32, local: Ipv4Addr, remote: Ipv4Addr, val: Route4CacheValue) {
        self.route_cache.put_v4(cache_type, local, remote, val);
    }

    fn put_v6(&self, cache_type: u32, local: Ipv6Addr, remote: Ipv6Addr, val: Route6CacheValue) {
        self.route_cache.put_v6(cache_type, local, remote, val);
    }

    fn put_v4_l2(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route4CacheValue,
    ) {
        self.route_cache.put_v4_l2(cache_type, local, remote, local_port, remote_port, proto, val);
    }

    fn put_v6_l2(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route6CacheValue,
    ) {
        self.route_cache.put_v6_l2(cache_type, local, remote, local_port, remote_port, proto, val);
    }

    fn lookup_v4(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> Option<Route4CacheValue> {
        self.route_cache.lookup_v4(Some(cache_type), local, remote)
    }

    fn lookup_v6(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
    ) -> Option<Route6CacheValue> {
        self.route_cache.lookup_v6(Some(cache_type), local, remote)
    }

    fn lookup_v4_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route4CacheValue> {
        self.route_cache.lookup_v4_l2(
            filter_cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
        )
    }

    fn lookup_v6_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route6CacheValue> {
        self.route_cache.lookup_v6_l2(
            filter_cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
        )
    }
}

macro_rules! impl_skel_route_cache_maps {
    ($ty:ty) => {
        impl<'a> RouteCacheMaps for $ty {
            fn ensure_ready(&self) {
                ensure_skel_cache_ready(&self.rt_cache_ctrl_map, &self.rt_cache_arena);
            }

            fn put_v4(
                &self,
                cache_type: u32,
                local: Ipv4Addr,
                remote: Ipv4Addr,
                val: Route4CacheValue,
            ) {
                put_skel_cache_v4(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    cache_type,
                    local,
                    remote,
                    val,
                );
            }

            fn put_v6(
                &self,
                cache_type: u32,
                local: Ipv6Addr,
                remote: Ipv6Addr,
                val: Route6CacheValue,
            ) {
                put_skel_cache_v6(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    cache_type,
                    local,
                    remote,
                    val,
                );
            }

            fn put_v4_l2(
                &self,
                cache_type: u32,
                local: Ipv4Addr,
                remote: Ipv4Addr,
                local_port: u16,
                remote_port: u16,
                proto: u8,
                val: Route4CacheValue,
            ) {
                put_skel_cache_v4_l2(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    cache_type,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                    val,
                );
            }

            fn put_v6_l2(
                &self,
                cache_type: u32,
                local: Ipv6Addr,
                remote: Ipv6Addr,
                local_port: u16,
                remote_port: u16,
                proto: u8,
                val: Route6CacheValue,
            ) {
                put_skel_cache_v6_l2(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    cache_type,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                    val,
                );
            }

            fn lookup_v4(
                &self,
                cache_type: u32,
                local: Ipv4Addr,
                remote: Ipv4Addr,
            ) -> Option<Route4CacheValue> {
                lookup_skel_cache_v4(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    Some(cache_type),
                    local,
                    remote,
                )
            }

            fn lookup_v6(
                &self,
                cache_type: u32,
                local: Ipv6Addr,
                remote: Ipv6Addr,
            ) -> Option<Route6CacheValue> {
                lookup_skel_cache_v6(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    Some(cache_type),
                    local,
                    remote,
                )
            }

            fn lookup_v4_l2(
                &self,
                filter_cache_type: Option<u32>,
                local: Ipv4Addr,
                remote: Ipv4Addr,
                local_port: u16,
                remote_port: u16,
                proto: u8,
            ) -> Option<Route4CacheValue> {
                lookup_skel_cache_v4_l2(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    filter_cache_type,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                )
            }

            fn lookup_v6_l2(
                &self,
                filter_cache_type: Option<u32>,
                local: Ipv6Addr,
                remote: Ipv6Addr,
                local_port: u16,
                remote_port: u16,
                proto: u8,
            ) -> Option<Route6CacheValue> {
                lookup_skel_cache_v6_l2(
                    &self.rt_cache_ctrl_map,
                    &self.rt_cache_arena,
                    filter_cache_type,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                )
            }
        }
    };
}

impl_skel_route_cache_maps!(crate::skel::tc_lan_route::TcLanRouteMaps<'a>);
impl_skel_route_cache_maps!(crate::skel::tc_wan_ingress_route::TcWanIngressRouteMaps<'a>);
impl_skel_route_cache_maps!(crate::skel::tc_wan_egress_route::TcWanEgressRouteMaps<'a>);
impl_skel_route_cache_maps!(crate::skel::xdp_wan_route::XdpWanRouteMaps<'a>);
// Fixtures exercising a route worker in isolation supply an untagged
// Ethernet frame. Production dispatch lives in xdp_lan_member.
impl<'obj> crate::skel::xdp_lan_route::XdpLanRouteProgs<'obj> {
    pub(crate) fn lan_worker(&self, frame: &[u8]) -> &libbpf_rs::ProgramMut<'obj> {
        match &frame[12..14] {
            [0x08, 0x00] => &self.xdp_route4_lan_ingress,
            [0x86, 0xdd] => &self.xdp_route6_lan_ingress,
            proto => panic!("unexpected test EtherType {proto:?}"),
        }
    }
}

impl_skel_route_cache_maps!(crate::skel::xdp_lan_route::XdpLanRouteMaps<'a>);

#[cfg(feature = "test-route")]
impl_skel_route_cache_maps!(crate::tests::route::test_route::TestRouteMaps<'a>);

#[cfg(feature = "bench")]
impl_skel_route_cache_maps!(crate::bench::bench_route::BenchRouteMaps<'a>);

pub(crate) const TARGET_IFINDEX: u32 = 11;
pub(crate) const WAN_IFINDEX: u32 = 6;

// Mirrors ROUTE_TYPE_* in maps/route/lan.rs and bpf route headers.
pub(crate) const LAN_ROUTE_TYPE: u8 = 0;
pub(crate) const ROUTE_TYPE_NEXTHOP: u8 = 1;
pub(crate) const WAN_ROUTE_TYPE: u8 = 2;

/// Expected-value builder: standard-layout FlowMark -> full mark u32 (encoded
/// via SocketMark, trace = 0). Behavioural assertions all go through domain
/// values; the wire format is pinned by the hex-oracle tests in
/// landscape-common's mark.rs, so this file stays untouched when the layout
/// changes.
pub(crate) fn normal_mark(action: FlowMarkAction, flow_id: u8, allow_reuse_port: bool) -> u32 {
    u32::from(SocketMark::new(
        MarkType::Normal(FlowMark::new(action, flow_id, allow_reuse_port)),
        0,
    ))
}

/// SkipRouteAndStage mark: host-originated traffic that bypasses both the
/// route lookup and the policy stages (SO_MARK on the DHCPv6-PD socket).
pub(crate) fn skip_route_and_stage_mark(chain_id: u16) -> u32 {
    u32::from(SocketMark::new(MarkType::SkipRouteAndStage { chain_id }, 0))
}

/// SkipRoute mark: host-originated traffic that bypasses only the route
/// lookup and keeps the policy stages (e.g. WAN-link probing).
pub(crate) fn skip_route_mark(chain_id: u16) -> u32 {
    u32::from(SocketMark::new(MarkType::SkipRoute { chain_id }, 0))
}

/// SkipAll mark: raw/pre-IP control traffic that bypasses the route lookup,
/// the policy stages and the terminal exit.
pub(crate) fn skip_all_mark(chain_id: u16) -> u32 {
    u32::from(SocketMark::new(MarkType::SkipAll { chain_id }, 0))
}

pub(crate) fn local_addr() -> Ipv6Addr {
    Ipv6Addr::from_str("fd00::10").unwrap()
}

pub(crate) fn remote_addr() -> Ipv6Addr {
    Ipv6Addr::from_str("2001:db8:2::20").unwrap()
}

pub(crate) fn gateway_addr() -> Ipv6Addr {
    Ipv6Addr::from_str("2001:db8:ffff::1").unwrap()
}

pub(crate) fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe {
        std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>())
    }
}

pub(crate) fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
}

#[allow(dead_code)]
pub(crate) fn lookup_inner_map<T: MapCore>(outer_map: &T, cache_index: u32) -> MapHandle {
    let inner_id = lookup_inner_map_id(outer_map, cache_index);
    MapHandle::from_map_id(inner_id as u32).expect("open route cache inner map")
}

#[allow(dead_code)]
pub(crate) fn lookup_inner_map_id<T: MapCore>(outer_map: &T, cache_index: u32) -> i32 {
    let value = outer_map
        .lookup(as_bytes(&cache_index), MapFlags::ANY)
        .expect("lookup route cache outer map")
        .expect("missing route cache inner map id");
    read_unaligned::<i32>(&value)
}

pub(crate) fn create_route4_cache_inner_map<M: RouteCacheMaps>(maps: &M, _cache_index: u32) {
    maps.ensure_ready();
}

pub(crate) fn create_route6_cache_inner_map<M: RouteCacheMaps>(maps: &M, _cache_index: u32) {
    maps.ensure_ready();
}

#[allow(dead_code)]
pub(crate) fn make_rt6_cache_key(local: Ipv6Addr, remote: Ipv6Addr) -> Route6CacheKey {
    Route6CacheKey {
        local_addr: local.to_bits().to_be_bytes(),
        remote_addr: remote.to_bits().to_be_bytes(),
    }
}

#[allow(dead_code)]
pub(crate) fn make_rt4_cache_key(local: Ipv4Addr, remote: Ipv4Addr) -> Route4CacheKey {
    Route4CacheKey {
        local_addr: local.to_bits().to_be(),
        remote_addr: remote.to_bits().to_be(),
    }
}

pub(crate) fn put_rt4_cache_entry<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    value: Route4CacheValue,
) {
    maps.put_v4(cache_index, local, remote, value);
}

pub(crate) fn put_rt6_cache_entry<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    value: Route6CacheValue,
) {
    maps.put_v6(cache_index, local, remote, value);
}

/// v4 twin of `put_rt6_cache_ifindex` (see `route4_cache_value` C layout).
/// Full-control v4 cache insert (mark / docker flag).
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_rt4_cache_full<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    ifindex: u32,
    has_mac: bool,
    mark_value: u32,
    is_docker: bool,
) {
    let value = Route4CacheValue {
        mark_value,
        ifindex,
        has_mac: has_mac as u8,
        target_kind: crate::maps::route::types::target_kind_to_u8(if is_docker {
            RouteTargetKind::ThirdPartyContainer
        } else {
            RouteTargetKind::WanLink
        }),
        ..Default::default()
    };
    put_rt4_cache_entry(maps, cache_index, local, remote, value);
}

pub(crate) fn put_rt4_cache_value<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    ifindex: u32,
    has_mac: bool,
    mark_value: u32,
) {
    put_rt4_cache_full(maps, cache_index, local, remote, ifindex, has_mac, mark_value, false);
}

#[allow(dead_code)]
pub(crate) fn put_rt4_cache_ifindex<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    ifindex: u32,
    has_mac: bool,
) {
    put_rt4_cache_value(maps, cache_index, local, remote, ifindex, has_mac, 0);
}

#[allow(dead_code)]
pub(crate) fn put_rt6_cache_ifindex<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    ifindex: u32,
    has_mac: bool,
) {
    put_rt6_cache_value(maps, cache_index, local, remote, ifindex, has_mac, 0);
}

/// Full-control v6 cache insert (mark / docker flag),
/// v6 twin of `put_rt4_cache_full`.
pub(crate) fn put_rt6_cache_value<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    ifindex: u32,
    has_mac: bool,
    mark_value: u32,
) {
    put_rt6_cache_full(maps, cache_index, local, remote, ifindex, has_mac, mark_value, false);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn put_rt6_cache_full<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    ifindex: u32,
    has_mac: bool,
    mark_value: u32,
    is_docker: bool,
) {
    let value = Route6CacheValue {
        mark_value,
        ifindex,
        has_mac: has_mac as u8,
        target_kind: crate::maps::route::types::target_kind_to_u8(if is_docker {
            RouteTargetKind::ThirdPartyContainer
        } else {
            RouteTargetKind::WanLink
        }),
        ..Default::default()
    };
    put_rt6_cache_entry(maps, cache_index, local, remote, value);
}

pub(crate) fn lookup_rt6_cache_value<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
) -> Option<Route6CacheValue> {
    maps.lookup_v6(cache_index, local, remote)
}

pub(crate) fn lookup_rt4_cache_value<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> Option<Route4CacheValue> {
    maps.lookup_v4(cache_index, local, remote)
}

#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_rt4_cache_l2_entry<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    value: Route4CacheValue,
) {
    maps.put_v4_l2(cache_index, local, remote, local_port, remote_port, proto, value);
}

#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_rt6_cache_l2_entry<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    value: Route6CacheValue,
) {
    maps.put_v6_l2(cache_index, local, remote, local_port, remote_port, proto, value);
}

#[allow(dead_code)]
pub(crate) fn lookup_rt4_cache_l2_value<M: RouteCacheMaps>(
    maps: &M,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route4CacheValue> {
    maps.lookup_v4_l2(None, local, remote, local_port, remote_port, proto)
}

#[allow(dead_code)]
pub(crate) fn lookup_rt6_cache_l2_value<M: RouteCacheMaps>(
    maps: &M,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route6CacheValue> {
    maps.lookup_v6_l2(None, local, remote, local_port, remote_port, proto)
}

#[allow(dead_code)]
pub(crate) fn lookup_rt4_cache_l2_typed<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route4CacheValue> {
    maps.lookup_v4_l2(Some(cache_index), local, remote, local_port, remote_port, proto)
}

#[allow(dead_code)]
pub(crate) fn lookup_rt6_cache_l2_typed<M: RouteCacheMaps>(
    maps: &M,
    cache_index: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route6CacheValue> {
    maps.lookup_v6_l2(Some(cache_index), local, remote, local_port, remote_port, proto)
}

/// v4 twin of `insert_ip6_vmac` (see `vmac_value` C layout).
pub(crate) fn insert_ip4_vmac<T: MapCore>(
    map: &T,
    addr: Ipv4Addr,
    mac: MacAddr,
    dev_mac: MacAddr,
    ifindex: u32,
) {
    let key = Vmac4Key { addr: addr.to_bits().to_be(), ifindex };

    let value = VmacValue {
        member_ifindex: ifindex,
        mac: mac.octets(),
        dev_mac: dev_mac.octets(),
        proto: 0x0800_u16.to_be(),
        ..Default::default()
    };

    map.update(as_bytes(&key), as_bytes(&value), MapFlags::ANY).expect("insert ip4_vmac entry");
}

pub(crate) fn insert_ip6_vmac<T: MapCore>(
    map: &T,
    addr: Ipv6Addr,
    mac: MacAddr,
    dev_mac: MacAddr,
    ifindex: u32,
) {
    let key = Vmac6Key { addr: addr.to_bits().to_be_bytes(), ifindex };

    let value = VmacValue {
        member_ifindex: ifindex,
        mac: mac.octets(),
        dev_mac: dev_mac.octets(),
        proto: 0xdd86,
        sourced: 0,
        ..Default::default()
    };

    map.update(as_bytes(&key), as_bytes(&value), MapFlags::ANY).expect("insert ip6_vmac entry");
}

/// Lookup an `ip6_vmac` binding: returns `(mac, dev_mac, member_ifindex)`.
pub(crate) fn lookup_ip6_vmac<T: MapCore>(
    map: &T,
    ifindex: u32,
    addr: Ipv6Addr,
) -> Option<([u8; 6], [u8; 6], u32)> {
    let key = Vmac6Key { addr: addr.to_bits().to_be_bytes(), ifindex };
    map.lookup(as_bytes(&key), MapFlags::ANY).expect("lookup ip6_vmac").map(|bytes| {
        let v: VmacValue = read_unaligned(&bytes);
        (v.mac, v.dev_mac, v.member_ifindex)
    })
}

/// Lookup an `ip4_vmac` binding: returns `(mac, dev_mac, member_ifindex)`.
pub(crate) fn lookup_ip4_vmac<T: MapCore>(
    map: &T,
    ifindex: u32,
    addr: Ipv4Addr,
) -> Option<([u8; 6], [u8; 6], u32)> {
    let key = Vmac4Key { addr: addr.to_bits().to_be(), ifindex };
    map.lookup(as_bytes(&key), MapFlags::ANY).expect("lookup ip4_vmac").map(|bytes| {
        let v: VmacValue = read_unaligned(&bytes);
        (v.mac, v.dev_mac, v.member_ifindex)
    })
}

/// Insert a `rt6_lan_map` entry. `key_addr` is the LPM key address, `value_addr`
/// the `addr` field of the value (route_type / ifindex / mac owned by the entry).
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_route6_lan_entry<T: MapCore>(
    map: &T,
    prefix: u8,
    key_addr: Ipv6Addr,
    value_addr: Ipv6Addr,
    route_type: u8,
    ifindex: u32,
    has_mac: bool,
    mac_addr: [u8; 6],
) {
    let key = Route6LanKey {
        prefixlen: prefix as u32,
        addr: key_addr.to_bits().to_be_bytes(),
    };
    let value = Route6LanInfo {
        has_mac,
        mac_addr,
        route_type,
        ifindex,
        addr: value_addr.to_bits().to_be_bytes(),
        ..Default::default()
    };
    map.update(as_bytes(&key), as_bytes(&value), MapFlags::ANY).expect("insert route6 lan entry");
}

/// v4 twin of `insert_route6_lan_entry` (see `route4_lan_info` C layout).
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_route4_lan_entry<T: MapCore>(
    map: &T,
    prefix: u8,
    key_addr: Ipv4Addr,
    value_addr: Ipv4Addr,
    route_type: u8,
    ifindex: u32,
    has_mac: bool,
    mac_addr: [u8; 6],
) {
    let key = Route4LanKey {
        prefixlen: prefix as u32,
        addr: key_addr.to_bits().to_be(),
    };
    let value = Route4LanInfo {
        has_mac,
        mac_addr,
        route_type,
        ifindex,
        addr: value_addr.to_bits().to_be(),
        ..Default::default()
    };
    map.update(as_bytes(&key), as_bytes(&value), MapFlags::ANY).expect("insert route4 lan entry");
}

/// `flow_match_map` entry matching the eth src mac (FLOW_ENTRY_MODE_MAC,
/// FLOW_MAC_MATCH_LEN).
#[allow(clippy::field_reassign_with_default)]
pub(crate) fn seed_flow_match_mac<T: MapCore>(map: &T, mac: [u8; 6], flow_id: u32) {
    let mut key = FlowMatchKey::default();
    key.prefixlen = 80; // FLOW_MAC_MATCH_LEN
    key.is_match_ip = 0; // FLOW_ENTRY_MODE_MAC
    key.set_src_mac(mac);
    map.update(as_bytes(&key), as_bytes(&flow_id), MapFlags::ANY)
        .expect("insert flow_match mac entry");
}

/// `flow_match_map` entry matching the IPv4 src address (FLOW_ENTRY_MODE_IP,
/// FLOW_IP_IPV4_MATCH_LEN).
///
/// Mirrors the BPF key construction (flow_match.h match_flow_id_v4): the IP
/// branch reuses the MAC-branch `match_key`, so the 4-byte
/// `src_addr.in6_u.u6_addr32[0]`
/// write leaves `mac[4..6]` in the union tail. Those bytes sit beyond the
/// 64-bit LPM comparison (8 key header bytes + 4 address bytes), so they do
/// NOT affect which entries match — the leak is cosmetic, not behavioural.
/// The helper still carries them so the key is byte-identical to the BPF
/// lookup key.
#[allow(clippy::field_reassign_with_default)]
pub(crate) fn seed_flow_match_ip_v4<T: MapCore>(
    map: &T,
    addr: Ipv4Addr,
    mac: [u8; 6],
    flow_id: u32,
) {
    let mut key = FlowMatchKey::default();
    key.prefixlen = 64; // FLOW_IP_IPV4_MATCH_LEN
    key.l3_protocol = 0; // LANDSCAPE_IPV4_TYPE
    key.is_match_ip = 1; // FLOW_ENTRY_MODE_IP
    key.set_src_mac(mac); // mac[4..6] leak into the key tail (see note above)
    key.set_src_ipv4_be(addr.to_bits());
    map.update(as_bytes(&key), as_bytes(&flow_id), MapFlags::ANY)
        .expect("insert flow_match ip entry");
}

// ---- ex tests/mod.rs: shared pinned-map handles ----

use std::path::Path;

/// Stands up every shared map inside `root` via the production per-domain
/// init code, then hands back pinned handles to the ones integration tests
/// seed / assert on. Mirrors what the deleted `share_map` skeleton used to
/// do for tests: maps are created before the programs under test load, so
/// their `LIBBPF_PIN_BY_NAME` maps are reused from the same pin root.
pub(crate) fn init_shared_maps_for_test(root: &Path) -> TestSharedMaps {
    let paths = crate::LandscapeMapPath::from_root(root);
    crate::maps::init_maps_for_test(&paths);
    TestSharedMaps::open(&paths)
}

/// Pinned handles to the shared maps integration tests read/write directly,
/// plus the unpinned [`RouteCache`] shared across route skeletons.
#[derive(Debug)]
#[allow(dead_code)] // handles exist for map-layout parity; not every test reads each one
pub(crate) struct TestSharedMaps {
    pub rt4_lan_map: libbpf_rs::MapHandle,
    pub rt6_lan_map: libbpf_rs::MapHandle,
    pub rt4_flow_target_map: libbpf_rs::MapHandle,
    pub rt6_flow_target_map: libbpf_rs::MapHandle,
    pub flow_l4_rule_map: libbpf_rs::MapHandle,
    pub route_cache: std::sync::Arc<RouteCache>,
}

impl TestSharedMaps {
    pub(crate) fn open(paths: &crate::LandscapeMapPath) -> Self {
        let pin = |path: &Path| {
            libbpf_rs::MapHandle::from_pinned_path(path)
                .unwrap_or_else(|e| panic!("open test map at {}: {e}", path.display()))
        };
        Self {
            rt4_lan_map: pin(&paths.rt4_lan_map),
            rt6_lan_map: pin(&paths.rt6_lan_map),
            rt4_flow_target_map: pin(&paths.rt4_flow_target_map),
            rt6_flow_target_map: pin(&paths.rt6_flow_target_map),
            flow_l4_rule_map: pin(&paths.flow_l4_rule_map),
            route_cache: std::sync::Arc::new(RouteCache::new().expect("create test RouteCache")),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn reuse_route_cache(
        &self,
        ctrl: &mut libbpf_rs::OpenMapMut<'_>,
        arena: &mut libbpf_rs::OpenMapMut<'_>,
    ) {
        self.route_cache.reuse_maps(ctrl, arena).expect("reuse test RouteCache");
    }
}
