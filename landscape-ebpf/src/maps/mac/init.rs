//! Startup creation/pinning of the VMAC maps and the DAD NS event ringbuf.
//!
//! Creation parameters mirror the C `SEC(".maps")` definitions in
//! `src/bpf/neigh/neigh_ip4.h`, `neigh_ip6.h` and `neigh_ip6_event.h`. Passing the
//! pin paths explicitly lets tests create the maps under an isolated
//! (temporary) bpffs directory.

use std::mem::size_of;
use std::path::Path;

use libbpf_rs::{MapHandle, MapType};

use crate::bpf_error::LdEbpfResult;
use crate::maps::{MapCreateSpec, ensure_pinned_map, recreate_pinned_map};

use super::types::{Vmac4Key, Vmac6Key, VmacValue};

const VMAC_MAX_ENTRIES: u32 = 4096;

/// Pin 文件名 = C map 符号名（见 `neigh_ip4.h` / `neigh_ip6.h` /
/// `neigh_ip6_event.h`）。
pub(crate) const IP4_VMAC_PIN: &str = "ip4_vmac";
pub(crate) const IP6_VMAC_PIN: &str = "ip6_vmac";
pub(crate) const IP6_DAO_EVENTS_PIN: &str = "ip6_dao_events";

/// `ip4_vmac`: `BPF_MAP_TYPE_LRU_HASH`, key `vmac4_key` (8), value
/// `vmac_value` (28), 4096 entries.
pub(crate) const IP4_VMAC_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::LruHash,
    name: IP4_VMAC_PIN,
    key_size: size_of::<Vmac4Key>() as u32,
    value_size: size_of::<VmacValue>() as u32,
    max_entries: VMAC_MAX_ENTRIES,
    map_flags: 0,
    inner: None,
};

/// `ip6_vmac`: `BPF_MAP_TYPE_LRU_HASH`, key `vmac6_key` (20), value
/// `vmac_value` (28), 4096 entries.
pub(crate) const IP6_VMAC_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::LruHash,
    name: IP6_VMAC_PIN,
    key_size: size_of::<Vmac6Key>() as u32,
    value_size: size_of::<VmacValue>() as u32,
    max_entries: VMAC_MAX_ENTRIES,
    map_flags: 0,
    inner: None,
};

/// `ip6_dao_events`: `BPF_MAP_TYPE_RINGBUF`, `1 << 18` bytes.
pub(crate) const IP6_DAO_EVENTS_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::RingBuf,
    name: IP6_DAO_EVENTS_PIN,
    key_size: 0,
    value_size: 0,
    max_entries: 1 << 18,
    map_flags: 0,
    inner: None,
};

/// Recreate the pinned `ip4_vmac` map at `path`.
pub fn init_ip4_vmac(path: &Path) -> LdEbpfResult<MapHandle> {
    recreate_pinned_map(&IP4_VMAC_SPEC, path)
}

/// Recreate the pinned `ip6_vmac` map at `path`.
pub fn init_ip6_vmac(path: &Path) -> LdEbpfResult<MapHandle> {
    recreate_pinned_map(&IP6_VMAC_SPEC, path)
}

/// Create or reuse the pinned `ip6_dao_events` ringbuf at `path`.
pub fn init_ip6_dao_events(path: &Path) -> LdEbpfResult<MapHandle> {
    ensure_pinned_map(&IP6_DAO_EVENTS_SPEC, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skel::tc_lan_dao::TcLanDaoSkelBuilder;
    use crate::skel::tc_lan_route::TcLanRouteSkelBuilder;
    use libbpf_rs::skel::SkelBuilder as _;

    #[test]
    fn ip_mac_map_params_match_skel() {
        let mut obj = std::mem::MaybeUninit::uninit();
        let open = TcLanRouteSkelBuilder::default().open(&mut obj).expect("open anchor skel");
        crate::maps::assert_skel_map_matches(&open.maps.ip4_vmac, &IP4_VMAC_SPEC);
        crate::maps::assert_skel_map_matches(&open.maps.ip6_vmac, &IP6_VMAC_SPEC);
    }

    #[test]
    fn ip6_dao_events_params_match_skel() {
        let mut obj = std::mem::MaybeUninit::uninit();
        let open = TcLanDaoSkelBuilder::default().open(&mut obj).expect("open anchor skel");
        crate::maps::assert_skel_map_matches(&open.maps.ip6_dao_events, &IP6_DAO_EVENTS_SPEC);
    }
}
