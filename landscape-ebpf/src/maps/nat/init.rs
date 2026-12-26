//! Startup creation/pinning of the NAT maps.
//!
//! Creation parameters mirror the C `SEC(".maps")` definitions in
//! `src/bpf/nat/nat6_static.h` and `nat_metric.h`. Passing the pin paths
//! explicitly lets tests create the maps under an isolated (temporary)
//! bpffs directory.

use std::mem::size_of;
use std::path::Path;

use libbpf_rs::{MapHandle, MapType};
use nix::unistd::{SysconfVar, sysconf};

use crate::bpf_error::LdEbpfResult;
use crate::maps::{MapCreateSpec, ensure_pinned_map};

use super::types::{StaticNat6MappingKey, StaticNat6MappingValue};

pub const STATIC_NAT_MAPPING_CACHE_SIZE: u32 = 1024 * 64;

/// Pin 文件名 = C map 符号名（见 `nat6_static.h` / `nat_metric.h`）。
pub(crate) const NAT6_STATIC_MAP_PIN: &str = "nat6_static_map";
pub(crate) const NAT_METRIC_EVENTS_PIN: &str = "nat_metric_events";
/// Pin file name for the DPI first-packet sample ringbuf (`dpi/dpi_sample.h`).
pub(crate) const DPI_SAMPLE_EVENTS_PIN: &str = "dpi_sample_events";

/// `nat6_static_map`: `BPF_MAP_TYPE_HASH`, key `static_nat6_mapping_key` (12),
/// value `static_nat6_mapping_value` (8), `STATIC_NAT_MAPPING_CACHE_SIZE`
/// entries.
pub(crate) const NAT6_STATIC_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Hash,
    name: NAT6_STATIC_MAP_PIN,
    key_size: size_of::<StaticNat6MappingKey>() as u32,
    value_size: size_of::<StaticNat6MappingValue>() as u32,
    max_entries: STATIC_NAT_MAPPING_CACHE_SIZE,
    map_flags: 0,
    inner: None,
};

/// `nat_metric_events`: `BPF_MAP_TYPE_RINGBUF`, `1 << 24` bytes.
pub(crate) const NAT_METRIC_EVENTS_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::RingBuf,
    name: NAT_METRIC_EVENTS_PIN,
    key_size: 0,
    value_size: 0,
    max_entries: 1 << 24,
    map_flags: 0,
    inner: None,
};

/// Full-size declaration in `dpi_sample.h`, used when sampling is enabled.
pub(crate) const DPI_SAMPLE_EVENTS_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::RingBuf,
    name: DPI_SAMPLE_EVENTS_PIN,
    key_size: 0,
    value_size: 0,
    max_entries: 1 << 23,
    map_flags: 0,
    inner: None,
};

/// Create or reuse the pinned `nat6_static_map` at `path`.
pub fn init_nat6_static_map(path: &Path) -> LdEbpfResult<MapHandle> {
    ensure_pinned_map(&NAT6_STATIC_MAP_SPEC, path)
}

/// Create or reuse the pinned `nat_metric_events` ringbuf at `path`.
pub fn init_nat_metric_events(path: &Path) -> LdEbpfResult<MapHandle> {
    ensure_pinned_map(&NAT_METRIC_EVENTS_SPEC, path)
}

/// Create or reuse the pinned `dpi_sample_events` ringbuf at `path`.
pub fn init_dpi_sample_events(path: &Path) -> LdEbpfResult<MapHandle> {
    init_dpi_sample_events_for_mode(path, crate::dpi::poc_enabled())
}

fn init_dpi_sample_events_for_mode(path: &Path, enabled: bool) -> LdEbpfResult<MapHandle> {
    let mut spec = DPI_SAMPLE_EVENTS_SPEC;
    if !enabled {
        // TC NAT4 still references the map. Explicit fd reuse adopts the pin's
        // capacity before libbpf checks it on load. Keep one data page while idle.
        let page =
            sysconf(SysconfVar::PAGE_SIZE).ok().flatten().and_then(|n| u32::try_from(n).ok());
        if let Some(size) = page.filter(|n| n.is_power_of_two()) {
            spec.max_entries = size;
        } else {
            tracing::warn!(?page, "invalid page size, keeping full DPI ring buffer");
        }
    }
    ensure_pinned_map(&spec, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skel::xdp_nat4_v4::XdpNat4V4SkelBuilder;
    use crate::skel::xdp_nat6::XdpNat6SkelBuilder;
    use libbpf_rs::skel::SkelBuilder as _;

    #[test]
    fn nat_map_params_match_skel() {
        let mut obj = std::mem::MaybeUninit::uninit();
        let open4 = XdpNat4V4SkelBuilder::default().open(&mut obj).expect("open anchor skel");
        crate::maps::assert_skel_map_matches(
            &open4.maps.nat_metric_events,
            &NAT_METRIC_EVENTS_SPEC,
        );
        let mut obj = std::mem::MaybeUninit::uninit();
        let open_tc4 = crate::skel::tc_nat4_v4::TcNat4V4SkelBuilder::default()
            .open(&mut obj)
            .expect("open tc_nat4_v4 skel");
        crate::maps::assert_skel_map_matches(
            &open_tc4.maps.dpi_sample_events,
            &DPI_SAMPLE_EVENTS_SPEC,
        );
        let mut obj = std::mem::MaybeUninit::uninit();
        let open6 = XdpNat6SkelBuilder::default().open(&mut obj).expect("open anchor skel");
        crate::maps::assert_skel_map_matches(&open6.maps.nat6_static_map, &NAT6_STATIC_MAP_SPEC);
    }

    #[cfg(feature = "test-nat")]
    #[test]
    fn tc_nat4_reuses_dpi_ringbuf_across_mode_changes() {
        use crate::landscape::pin_and_reuse_map;
        use crate::skel::tc_nat4_v4::TcNat4V4SkelBuilder;
        use crate::test_support::isolated_pin_root;
        use libbpf_rs::{MapCore, skel::OpenSkel};

        let root = isolated_pin_root("dpi-ringbuf");
        let path = root.join(DPI_SAMPLE_EVENTS_PIN);
        let page = u32::try_from(sysconf(SysconfVar::PAGE_SIZE).unwrap().unwrap()).unwrap();
        assert!(page.is_power_of_two());
        let mut previous_id = None;
        for enabled in [false, true, false] {
            let expected = if enabled { 1 << 23 } else { page };
            let pinned = init_dpi_sample_events_for_mode(&path, enabled).unwrap();
            let id = pinned.info().unwrap().info.id;
            assert_eq!(pinned.max_entries(), expected);
            assert_ne!(previous_id.replace(id), Some(id));
            let reused = init_dpi_sample_events_for_mode(&path, enabled).unwrap();
            assert_eq!(reused.info().unwrap().info.id, id);

            let mut builder = TcNat4V4SkelBuilder::default();
            builder.object_builder_mut().pin_root_path(&root).unwrap();
            let mut obj = std::mem::MaybeUninit::uninit();
            let mut open = builder.open(&mut obj).unwrap();
            open.maps.rodata_data.as_deref_mut().unwrap().dpi_enabled = enabled;
            pin_and_reuse_map(&mut open.maps.dpi_sample_events, &path).unwrap();
            let skel = open.load().unwrap();
            let loaded = &skel.maps.dpi_sample_events;
            assert_eq!(loaded.info().unwrap().info.id, id);
            assert_eq!(loaded.max_entries(), expected);
            eprintln!(
                "DPI enabled={enabled}, id={id}, capacity={expected}, memlock={:?}",
                loaded.query_fdinfo().unwrap().memlock
            );
        }
    }
}
