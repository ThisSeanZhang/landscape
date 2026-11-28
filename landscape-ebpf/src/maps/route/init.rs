//! Startup creation/pinning of the route-domain maps and creation specs for
//! the unpinned shared Arena verdict cache (`rt_cache_arena` + `rt_cache_ctrl_map`).

use std::mem::size_of;
use std::path::Path;

use libbpf_rs::{MapHandle, MapType, libbpf_sys};

use crate::bpf_error::LdEbpfResult;
use crate::maps::{MapCreateSpec, recreate_pinned_map};

use super::types::{
    ROUTE_FLOW_TARGET_MAX_ENTRIES, RT_CACHE_ARENA_PAGES, RT_CACHE_CTRL_STATE_BYTES, Route4LanInfo,
    Route4LanKey, Route6LanInfo, Route6LanKey, RouteTargetBank,
};

const LAN_ROUTE_MAX_ENTRIES: u32 = 1024;
const FLOW_TARGET_MAX_ENTRIES: u32 = ROUTE_FLOW_TARGET_MAX_ENTRIES;

/// Pin 文件名 = C map 符号名（见 `route4_lan.h` / `route4_slot.h`）。
pub(crate) const RT4_LAN_MAP_PIN: &str = "rt4_lan_map";
pub(crate) const RT6_LAN_MAP_PIN: &str = "rt6_lan_map";
pub(crate) const RT4_FLOW_TARGET_MAP_PIN: &str = "rt4_flow_target_map";
pub(crate) const RT6_FLOW_TARGET_MAP_PIN: &str = "rt6_flow_target_map";

/// Unpinned route-cache map symbol names (see `route_cache.h`).
pub(crate) const RT_CACHE_ARENA_NAME: &str = "rt_cache_arena";
pub(crate) const RT_CACHE_CTRL_MAP_NAME: &str = "rt_cache_ctrl_map";

/// `rt4_lan_map`: `BPF_MAP_TYPE_LPM_TRIE`, key `route4_lan_key` (8), value
/// `route4_lan_info` (16), 1024 entries, `BPF_F_NO_PREALLOC`.
pub(crate) const RT4_LAN_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::LpmTrie,
    name: RT4_LAN_MAP_PIN,
    key_size: size_of::<Route4LanKey>() as u32,
    value_size: size_of::<Route4LanInfo>() as u32,
    max_entries: LAN_ROUTE_MAX_ENTRIES,
    map_flags: libbpf_sys::BPF_F_NO_PREALLOC,
    inner: None,
};

/// `rt6_lan_map`: `BPF_MAP_TYPE_LPM_TRIE`, key `route6_lan_key` (20), value
/// `route6_lan_info` (32), 1024 entries, `BPF_F_NO_PREALLOC`.
pub(crate) const RT6_LAN_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::LpmTrie,
    name: RT6_LAN_MAP_PIN,
    key_size: size_of::<Route6LanKey>() as u32,
    value_size: size_of::<Route6LanInfo>() as u32,
    max_entries: LAN_ROUTE_MAX_ENTRIES,
    map_flags: libbpf_sys::BPF_F_NO_PREALLOC,
    inner: None,
};

/// `rt4_flow_target_map`: `BPF_MAP_TYPE_ARRAY`, key `flow_id` (4), value
/// `route4_target_bank` (408), 256 entries, `BPF_F_MMAPABLE`.
pub(crate) const RT4_FLOW_TARGET_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Array,
    name: RT4_FLOW_TARGET_MAP_PIN,
    key_size: 4,
    value_size: size_of::<RouteTargetBank>() as u32,
    max_entries: FLOW_TARGET_MAX_ENTRIES,
    map_flags: libbpf_sys::BPF_F_MMAPABLE,
    inner: None,
};

/// `rt6_flow_target_map`: same layout as the IPv4 map.
pub(crate) const RT6_FLOW_TARGET_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Array,
    name: RT6_FLOW_TARGET_MAP_PIN,
    key_size: 4,
    value_size: size_of::<RouteTargetBank>() as u32,
    max_entries: FLOW_TARGET_MAX_ENTRIES,
    map_flags: libbpf_sys::BPF_F_MMAPABLE,
    inner: None,
};

/// `rt_cache_arena`: `BPF_MAP_TYPE_ARENA`, 3072 pages (12 MiB), `BPF_F_MMAPABLE` (unpinned).
pub(crate) const RT_CACHE_ARENA_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Arena,
    name: RT_CACHE_ARENA_NAME,
    key_size: 0,
    value_size: 0,
    max_entries: RT_CACHE_ARENA_PAGES,
    map_flags: libbpf_sys::BPF_F_MMAPABLE,
    inner: None,
};

/// `rt_cache_ctrl_map`: `BPF_MAP_TYPE_ARRAY`, 1 entry of `rt_cache_ctrl_state`, `BPF_F_MMAPABLE` (unpinned).
pub(crate) const RT_CACHE_CTRL_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Array,
    name: RT_CACHE_CTRL_MAP_NAME,
    key_size: 4,
    value_size: RT_CACHE_CTRL_STATE_BYTES,
    max_entries: 1,
    map_flags: libbpf_sys::BPF_F_MMAPABLE,
    inner: None,
};

/// Recreate the pinned `rt4_lan_map` at `path` (LAN routes are re-synced on
/// every boot).
pub fn init_rt4_lan_map(path: &Path) -> LdEbpfResult<MapHandle> {
    recreate_pinned_map(&RT4_LAN_MAP_SPEC, path)
}

/// Recreate the pinned `rt6_lan_map` at `path` (LAN routes are re-synced on
/// every boot).
pub fn init_rt6_lan_map(path: &Path) -> LdEbpfResult<MapHandle> {
    recreate_pinned_map(&RT6_LAN_MAP_SPEC, path)
}

/// Recreate the pinned `rt4_flow_target_map` at `path` (selectors are
/// re-synced from user space on every boot).
pub fn init_rt4_flow_target_map(path: &Path) -> LdEbpfResult<MapHandle> {
    recreate_pinned_map(&RT4_FLOW_TARGET_MAP_SPEC, path)
}

/// Recreate the pinned `rt6_flow_target_map` at `path`.
pub fn init_rt6_flow_target_map(path: &Path) -> LdEbpfResult<MapHandle> {
    recreate_pinned_map(&RT6_FLOW_TARGET_MAP_SPEC, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skel::xdp_wan_route::XdpWanRouteSkelBuilder;
    use libbpf_rs::skel::SkelBuilder as _;

    #[test]
    fn route_map_params_match_skel() {
        let mut obj = std::mem::MaybeUninit::uninit();
        let open = XdpWanRouteSkelBuilder::default().open(&mut obj).expect("open anchor skel");
        crate::maps::assert_skel_map_matches(&open.maps.rt4_lan_map, &RT4_LAN_MAP_SPEC);
        crate::maps::assert_skel_map_matches(&open.maps.rt6_lan_map, &RT6_LAN_MAP_SPEC);
        crate::maps::assert_skel_map_matches(
            &open.maps.rt4_flow_target_map,
            &RT4_FLOW_TARGET_MAP_SPEC,
        );
        crate::maps::assert_skel_map_matches(
            &open.maps.rt6_flow_target_map,
            &RT6_FLOW_TARGET_MAP_SPEC,
        );
        crate::maps::assert_skel_map_matches(&open.maps.rt_cache_arena, &RT_CACHE_ARENA_SPEC);
        crate::maps::assert_skel_map_matches(&open.maps.rt_cache_ctrl_map, &RT_CACHE_CTRL_MAP_SPEC);
    }
}
