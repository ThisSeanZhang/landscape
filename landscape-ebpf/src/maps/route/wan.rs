//! Per-flow WAN target selector maps (`rt4/6_flow_target_map`).
//!
//! Each map entry is a double-buffered selector bank. The publisher fills the
//! inactive zone and release-publishes a new header; readers only load the
//! header once. A 5ms grace period (except in tests) protects the retired zone
//! from being reused while a dataplane program may still be reading it.

use std::mem::size_of;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use landscape_common::database::FlowId;
use landscape_common::domain::flow::config::FlowBalanceMode;
use landscape_common::route::WanRouteTarget;
use landscape_common::route::dataplane::{
    FlowWanTargets, PublishError, PublishOutcome, WanTargetBatch, WanTargetCandidate,
};
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use zerocopy::IntoBytes;

use crate::maps::{
    LandscapeMapPath, ROUTE_FLOW_TARGET_MAX_ENTRIES, ROUTE_MAX_TARGETS, RouteTargetBank,
    RouteTargetSelector,
};

use super::selector::{
    balance_mode_type, compile_selector, header_type, header_version, header_zone, pack_header,
};

const FLOW_TARGET_MAX_ENTRIES: usize = ROUTE_FLOW_TARGET_MAX_ENTRIES as usize;

fn flip_grace() -> Duration {
    if cfg!(test) { Duration::ZERO } else { Duration::from_millis(5) }
}

/// Serializes publishers and remembers the last header flip so the retired
/// zone is not reused before the grace period elapses.
static PUBLISH_STATE: OnceLock<tokio::sync::Mutex<Option<Instant>>> = OnceLock::new();

struct MmapRegion {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is process-wide shared memory; PUBLISH_STATE serializes
// all writers, and moving the owning task between runtime threads does not
// change the mapping's validity.
unsafe impl Send for MmapRegion {}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        // SAFETY: `ptr`/`len` are exactly the range returned by mmap below.
        unsafe {
            libc::munmap(self.ptr.cast(), self.len);
        }
    }
}

impl MmapRegion {
    fn open(map: &MapHandle) -> std::io::Result<Self> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let needed = FLOW_TARGET_MAX_ENTRIES * size_of::<RouteTargetBank>();
        let len = (needed + page - 1) & !(page - 1);
        // SAFETY: standard shared mmap of a BPF_F_MMAPABLE ARRAY value area.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map.as_fd().as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { ptr: ptr.cast::<u8>(), len })
    }

    fn bank(&self, flow_id: FlowId) -> *mut RouteTargetBank {
        // SAFETY: callers validate `flow_id < FLOW_TARGET_MAX_ENTRIES`.
        unsafe {
            self.ptr.add(flow_id as usize * size_of::<RouteTargetBank>()).cast::<RouteTargetBank>()
        }
    }
}

struct Change {
    flow_id: FlowId,
    ty: u64,
    selector: RouteTargetSelector,
    outcome: PublishOutcome,
}

fn classify_selector_change(
    old_ty: u64,
    current: &RouteTargetSelector,
    new_ty: u64,
    next: &RouteTargetSelector,
) -> PublishOutcome {
    if old_ty == new_ty && current == next {
        return PublishOutcome::Unchanged;
    }
    let n = current.n as usize;
    if old_ty != new_ty || current.n != next.n || n > ROUTE_MAX_TARGETS {
        return PublishOutcome::TargetsChanged;
    }
    let cur_targets = &current.target[..n];
    let next_targets = &next.target[..n];
    // `compile_selector` deduplicates forwarding targets, so both slices hold
    // `n` unique `Route4TargetInfo` entries (`n <= ROUTE_MAX_TARGETS`). When
    // every active target and its forwarding attributes (`ifindex`, `has_mac`,
    // `target_kind`, `link_chain_id`) stay identical, only the cumulative weight
    // thresholds changed and existing L1/L2 cached flows can stay pinned.
    let same_target_set = cur_targets.iter().all(|t| next_targets.contains(t))
        && next_targets.iter().all(|t| cur_targets.contains(t));
    if same_target_set { PublishOutcome::WeightsChanged } else { PublishOutcome::TargetsChanged }
}

fn plan_changes(region: &MmapRegion, updates: &[FlowWanTargets]) -> Vec<Change> {
    let mut changes = Vec::new();
    for update in updates {
        let flow_id = update.flow_id;
        if flow_id as usize >= FLOW_TARGET_MAX_ENTRIES {
            tracing::warn!(flow_id, "flow id out of range for WAN target selector map");
            continue;
        }
        let ty = balance_mode_type(update.balance_mode);
        let selector = compile_selector(update.balance_mode, &update.candidates);
        let bank_ptr = region.bank(flow_id);
        // SAFETY: `flow_id` is range-checked above and the mapping covers the
        // whole array. Header is only touched through the atomic pointer and
        // the zone through a raw pointer, so no reference aliases `header`.
        let header = unsafe { (*bank_ptr.cast::<AtomicU64>()).load(Ordering::Acquire) };
        let active = header_zone(header);
        let current = unsafe {
            std::ptr::addr_of!((*bank_ptr).zone).cast::<RouteTargetSelector>().add(active).read()
        };
        let outcome = classify_selector_change(header_type(header), &current, ty, &selector);
        if outcome == PublishOutcome::Unchanged {
            continue;
        }
        changes.push(Change { flow_id, ty, selector, outcome });
    }
    changes
}

fn publish_changes(region: &MmapRegion, changes: &[Change]) -> Result<(), PublishError> {
    for change in changes {
        let bank_ptr = region.bank(change.flow_id);
        let header_ptr = bank_ptr.cast::<AtomicU64>();
        let old = unsafe { (*header_ptr).load(Ordering::Acquire) };
        let active = header_zone(old);
        let inactive = active ^ 1;
        // SAFETY: the inactive zone is not read by dataplane readers, and the
        // publish lock excludes other writers. Writing through a raw pointer
        // keeps `header` exclusively owned by the atomic pointer.
        unsafe {
            std::ptr::addr_of_mut!((*bank_ptr).zone)
                .cast::<RouteTargetSelector>()
                .add(inactive)
                .write(change.selector);
        }
        let new_header = pack_header(header_version(old) + 1, change.ty);
        unsafe {
            (*header_ptr)
                .compare_exchange(old, new_header, Ordering::Release, Ordering::Relaxed)
                .map_err(|actual| {
                    PublishError::new(format!(
                        "WAN target selector header changed under the publish lock (flow {}, old {old}, actual {actual})",
                        change.flow_id
                    ))
                })?;
        }
    }
    Ok(())
}

async fn publish_with_maps(
    v4_map: Option<&MapHandle>,
    v6_map: Option<&MapHandle>,
    batch: &WanTargetBatch,
    last_flip: &mut Option<Instant>,
) -> Result<PublishOutcome, PublishError> {
    let v4_region = match v4_map {
        Some(map) if !batch.v4.is_empty() => Some(
            MmapRegion::open(map)
                .map_err(|e| PublishError::new(format!("mmap rt4_flow_target_map failed: {e}")))?,
        ),
        _ => None,
    };
    let v6_region = match v6_map {
        Some(map) if !batch.v6.is_empty() => Some(
            MmapRegion::open(map)
                .map_err(|e| PublishError::new(format!("mmap rt6_flow_target_map failed: {e}")))?,
        ),
        _ => None,
    };

    let v4_changes = v4_region.as_ref().map(|r| plan_changes(r, &batch.v4)).unwrap_or_default();
    let v6_changes = v6_region.as_ref().map(|r| plan_changes(r, &batch.v6)).unwrap_or_default();
    if v4_changes.is_empty() && v6_changes.is_empty() {
        return Ok(PublishOutcome::Unchanged);
    }

    if let Some(last) = *last_flip {
        let elapsed = last.elapsed();
        let grace = flip_grace();
        if elapsed < grace {
            tokio::time::sleep(grace - elapsed).await;
        }
    }

    if let Some(region) = &v4_region {
        publish_changes(region, &v4_changes)?;
    }
    if let Some(region) = &v6_region {
        publish_changes(region, &v6_changes)?;
    }
    *last_flip = Some(Instant::now());
    let outcome = v4_changes
        .iter()
        .chain(v6_changes.iter())
        .fold(PublishOutcome::Unchanged, |acc, c| acc.merge(c.outcome));
    Ok(outcome)
}

/// Replace each listed flow's WAN target selector atomically. Empty target
/// lists clear a flow; flows not listed are preserved.
pub(crate) async fn replace_wan_route_targets(
    paths: &LandscapeMapPath,
    batch: &WanTargetBatch,
) -> Result<PublishOutcome, PublishError> {
    if batch.is_empty() {
        return Ok(PublishOutcome::Unchanged);
    }

    let state = PUBLISH_STATE.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut last_flip = state.lock().await;

    let v4_map = if batch.v4.is_empty() {
        None
    } else {
        Some(
            MapHandle::from_pinned_path(&paths.rt4_flow_target_map)
                .map_err(|e| PublishError::new(format!("open pinned rt4_flow_target_map: {e}")))?,
        )
    };
    let v6_map = if batch.v6.is_empty() {
        None
    } else {
        Some(
            MapHandle::from_pinned_path(&paths.rt6_flow_target_map)
                .map_err(|e| PublishError::new(format!("open pinned rt6_flow_target_map: {e}")))?,
        )
    };

    publish_with_maps(v4_map.as_ref(), v6_map.as_ref(), batch, &mut last_flip).await
}

#[allow(dead_code)]
fn candidates_for_family(targets: &[(WanRouteTarget, u32)], ipv4: bool) -> Vec<WanTargetCandidate> {
    targets
        .iter()
        .filter(|(target, weight)| {
            *weight > 0
                && match target.info.gateway_ip {
                    IpAddr::V4(_) => ipv4,
                    IpAddr::V6(_) => !ipv4,
                }
        })
        .map(|(target, weight)| WanTargetCandidate::from_target(target, *weight))
        .collect()
}

#[allow(dead_code)]
fn seed_selector<T: MapCore>(
    map: &T,
    flow_id: FlowId,
    balance_mode: FlowBalanceMode,
    selector: RouteTargetSelector,
) {
    let mut bank = RouteTargetBank {
        header: pack_header(1, balance_mode_type(balance_mode)),
        ..Default::default()
    };
    bank.zone[0] = selector;
    bank.zone[1] = selector;
    map.update(&flow_id.to_ne_bytes(), bank.as_bytes(), MapFlags::ANY)
        .unwrap_or_else(|e| panic!("seed WAN selector for flow {flow_id}: {e}"));
}

/// Test/bench helper: seed both zones with the same selector (`DstIp` mode).
#[allow(dead_code)]
pub(crate) fn seed_flow_targets_v4<T: MapCore>(
    map: &T,
    flow_id: FlowId,
    targets: &[(WanRouteTarget, u32)],
) {
    seed_flow_targets_v4_with_mode(map, flow_id, FlowBalanceMode::DstIp, targets);
}

/// Test/bench helper: seed both zones with the same selector and explicit balance mode.
#[allow(dead_code)]
pub(crate) fn seed_flow_targets_v4_with_mode<T: MapCore>(
    map: &T,
    flow_id: FlowId,
    balance_mode: FlowBalanceMode,
    targets: &[(WanRouteTarget, u32)],
) {
    let candidates = candidates_for_family(targets, true);
    seed_selector(map, flow_id, balance_mode, compile_selector(balance_mode, &candidates));
}

/// Test/bench helper: seed both zones with the same selector (`DstIp` mode).
#[allow(dead_code)]
pub(crate) fn seed_flow_targets_v6<T: MapCore>(
    map: &T,
    flow_id: FlowId,
    targets: &[(WanRouteTarget, u32)],
) {
    seed_flow_targets_v6_with_mode(map, flow_id, FlowBalanceMode::DstIp, targets);
}

/// Test/bench helper: seed both zones with the same selector and explicit balance mode.
#[allow(dead_code)]
pub(crate) fn seed_flow_targets_v6_with_mode<T: MapCore>(
    map: &T,
    flow_id: FlowId,
    balance_mode: FlowBalanceMode,
    targets: &[(WanRouteTarget, u32)],
) {
    let candidates = candidates_for_family(targets, false);
    seed_selector(map, flow_id, balance_mode, compile_selector(balance_mode, &candidates));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maps::route::{RT4_FLOW_TARGET_MAP_SPEC, RT6_FLOW_TARGET_MAP_SPEC};
    use zerocopy::FromBytes;

    fn dummy_v4(ifindex: u32) -> landscape_common::route::RouteTargetInfo {
        landscape_common::route::RouteTargetInfo::dummy(
            ifindex,
            "wan",
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
    }

    fn dummy_v6(ifindex: u32) -> landscape_common::route::RouteTargetInfo {
        landscape_common::route::RouteTargetInfo::dummy(
            ifindex,
            "wan",
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        )
    }

    async fn publish(
        v4_map: &MapHandle,
        v6_map: &MapHandle,
        batch: &WanTargetBatch,
    ) -> Result<PublishOutcome, PublishError> {
        let mut last = None;
        publish_with_maps(Some(v4_map), Some(v6_map), batch, &mut last).await
    }

    #[tokio::test]
    async fn publish_flips_zone_and_clears() {
        let v4 = crate::maps::create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let v6 = crate::maps::create_map_handle(&RT6_FLOW_TARGET_MAP_SPEC).unwrap();
        let targets = [(WanRouteTarget::link(3, dummy_v4(11)), 1)];
        let update = WanTargetBatch::new(
            vec![FlowWanTargets::new(
                5,
                vec![WanTargetCandidate::from_target(&targets[0].0, targets[0].1)],
            )],
            Vec::new(),
        );

        assert_eq!(publish(&v4, &v6, &update).await.unwrap(), PublishOutcome::TargetsChanged);
        let raw = v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap();
        let bank = RouteTargetBank::read_from_bytes(&raw).unwrap();
        assert_eq!(header_zone(bank.header), 1);
        assert_eq!(bank.zone[1].n, 1);
        assert_eq!(bank.zone[1].target[0].ifindex, 11);

        // Re-publishing the same selector is a no-op.
        assert_eq!(publish(&v4, &v6, &update).await.unwrap(), PublishOutcome::Unchanged);

        // Clearing flips to the empty zone.
        let clear = WanTargetBatch::new(vec![FlowWanTargets::clear(5)], Vec::new());
        assert_eq!(publish(&v4, &v6, &clear).await.unwrap(), PublishOutcome::TargetsChanged);
        let raw = v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap();
        let bank = RouteTargetBank::read_from_bytes(&raw).unwrap();
        assert_eq!(header_zone(bank.header), 0);
        assert_eq!(bank.zone[0].n, 0);
    }

    #[tokio::test]
    async fn publish_filters_family() {
        let v4 = crate::maps::create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let v6 = crate::maps::create_map_handle(&RT6_FLOW_TARGET_MAP_SPEC).unwrap();
        let v4_targets = [(WanRouteTarget::link(3, dummy_v4(11)), 1)];
        let v6_targets = [(WanRouteTarget::link(3, dummy_v6(12)), 1)];
        let batch = WanTargetBatch::new(
            vec![FlowWanTargets::new(
                5,
                vec![WanTargetCandidate::from_target(&v4_targets[0].0, v4_targets[0].1)],
            )],
            vec![FlowWanTargets::new(
                5,
                vec![WanTargetCandidate::from_target(&v6_targets[0].0, v6_targets[0].1)],
            )],
        );

        assert_eq!(publish(&v4, &v6, &batch).await.unwrap(), PublishOutcome::TargetsChanged);

        let raw4 = v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap();
        let raw6 = v6.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap();
        let bank4 = RouteTargetBank::read_from_bytes(&raw4).unwrap();
        let bank6 = RouteTargetBank::read_from_bytes(&raw6).unwrap();
        assert_eq!(bank4.zone[1].target[0].ifindex, 11);
        assert_eq!(bank6.zone[1].target[0].ifindex, 12);
    }

    #[tokio::test]
    async fn publish_encodes_balance_mode_and_flips_on_mode_change() {
        let v4 = crate::maps::create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let v6 = crate::maps::create_map_handle(&RT6_FLOW_TARGET_MAP_SPEC).unwrap();
        let v4_cand =
            vec![WanTargetCandidate::from_target(&WanRouteTarget::link(3, dummy_v4(11)), 1)];
        let v6_cand =
            vec![WanTargetCandidate::from_target(&WanRouteTarget::link(4, dummy_v6(12)), 1)];

        // Initial publish in FiveTuple mode sets header type = TARGET_TYPE_FIVE_TUPLE (1).
        let five_tuple = WanTargetBatch::new(
            vec![FlowWanTargets::with_mode(5, FlowBalanceMode::FiveTuple, v4_cand.clone())],
            vec![FlowWanTargets::with_mode(5, FlowBalanceMode::FiveTuple, v6_cand.clone())],
        );
        assert_eq!(publish(&v4, &v6, &five_tuple).await.unwrap(), PublishOutcome::TargetsChanged);

        let bank4 = RouteTargetBank::read_from_bytes(
            &v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap(),
        )
        .unwrap();
        let bank6 = RouteTargetBank::read_from_bytes(
            &v6.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(header_zone(bank4.header), 1);
        assert_eq!(header_type(bank4.header), crate::maps::route::selector::TARGET_TYPE_FIVE_TUPLE);
        assert_eq!(header_type(bank6.header), crate::maps::route::selector::TARGET_TYPE_FIVE_TUPLE);

        // Identical FiveTuple re-publish is Unchanged.
        assert_eq!(publish(&v4, &v6, &five_tuple).await.unwrap(), PublishOutcome::Unchanged);

        // Switching FiveTuple -> DstIp with identical candidates MUST report TargetsChanged and flip zone + type.
        let dst_ip = WanTargetBatch::new(
            vec![FlowWanTargets::with_mode(5, FlowBalanceMode::DstIp, v4_cand)],
            vec![FlowWanTargets::with_mode(5, FlowBalanceMode::DstIp, v6_cand)],
        );
        assert_eq!(publish(&v4, &v6, &dst_ip).await.unwrap(), PublishOutcome::TargetsChanged);

        let bank4 = RouteTargetBank::read_from_bytes(
            &v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(header_zone(bank4.header), 0);
        assert_eq!(header_type(bank4.header), crate::maps::route::selector::TARGET_TYPE_DST_IP);
    }

    #[tokio::test]
    async fn failover_replaces_the_only_active_chain_on_a_shared_interface() {
        let v4 = crate::maps::create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let v6 = crate::maps::create_map_handle(&RT6_FLOW_TARGET_MAP_SPEC).unwrap();
        for chain in [3, 4, 3] {
            let candidate =
                WanTargetCandidate::from_target(&WanRouteTarget::link(chain, dummy_v4(11)), 1);
            let batch = WanTargetBatch::new(
                vec![FlowWanTargets::with_mode(5, FlowBalanceMode::Failover, vec![candidate])],
                Vec::new(),
            );
            assert_eq!(publish(&v4, &v6, &batch).await.unwrap(), PublishOutcome::TargetsChanged);
            assert_eq!(publish(&v4, &v6, &batch).await.unwrap(), PublishOutcome::Unchanged);
            let raw = v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap();
            let bank = RouteTargetBank::read_from_bytes(&raw).unwrap();
            let active = &bank.zone[header_zone(bank.header)];
            assert_eq!(active.failover, 1);
            assert_eq!(active.n, 1);
            assert_eq!(active.target[0].link_chain_id, chain);
        }
    }

    #[tokio::test]
    async fn publish_distinguishes_weight_swings_from_target_and_mode_changes() {
        let v4 = crate::maps::create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let v6 = crate::maps::create_map_handle(&RT6_FLOW_TARGET_MAP_SPEC).unwrap();
        let t1 = WanRouteTarget::link(3, dummy_v4(11));
        let t2 = WanRouteTarget::link(4, dummy_v4(12));

        let make_batch = |w1: u32, w2: u32| {
            WanTargetBatch::new(
                vec![FlowWanTargets::with_mode(
                    5,
                    FlowBalanceMode::FiveTuple,
                    vec![
                        WanTargetCandidate::from_target(&t1, w1),
                        WanTargetCandidate::from_target(&t2, w2),
                    ],
                )],
                Vec::new(),
            )
        };

        // 1. Initial 1:1 publish adds active members -> TargetsChanged.
        assert_eq!(
            publish(&v4, &v6, &make_batch(1, 1)).await.unwrap(),
            PublishOutcome::TargetsChanged
        );
        let bank_1_1 = RouteTargetBank::read_from_bytes(
            &v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap(),
        )
        .unwrap();
        let z_init = header_zone(bank_1_1.header);
        let cut_1_1 = bank_1_1.zone[z_init].cut[0];

        // 2. Pure weight swing 1:1 -> 3:1 flips active zone and updates cuts, returning WeightsChanged.
        let out_3_1 = publish(&v4, &v6, &make_batch(3, 1)).await.unwrap();
        assert_eq!(out_3_1, PublishOutcome::WeightsChanged);
        assert!(out_3_1.changed());
        assert!(!out_3_1.needs_cache_invalidation());

        let bank_3_1 = RouteTargetBank::read_from_bytes(
            &v4.lookup(&5u32.to_ne_bytes(), MapFlags::ANY).unwrap().unwrap(),
        )
        .unwrap();
        let z_swing = header_zone(bank_3_1.header);
        assert_eq!(z_swing, z_init ^ 1, "weight swing must still flip double-buffered zone");
        assert!(bank_3_1.zone[z_swing].cut[0] > cut_1_1);

        // 3. Swinging weights back 3:1 -> 1:2 also returns WeightsChanged.
        assert_eq!(
            publish(&v4, &v6, &make_batch(1, 2)).await.unwrap(),
            PublishOutcome::WeightsChanged
        );

        // 4. Setting one target's weight to 0 shrinks active target set (2 -> 1) -> TargetsChanged.
        assert_eq!(
            publish(&v4, &v6, &make_batch(1, 0)).await.unwrap(),
            PublishOutcome::TargetsChanged
        );

        // 5. Restoring positive weight expands active target set (1 -> 2) -> TargetsChanged.
        assert_eq!(
            publish(&v4, &v6, &make_batch(1, 2)).await.unwrap(),
            PublishOutcome::TargetsChanged
        );

        // 6. Changing link_chain_id on an active member (same n == 2) -> TargetsChanged.
        let t2_reanchored = WanRouteTarget::link(9, dummy_v4(12));
        let reanchored = WanTargetBatch::new(
            vec![FlowWanTargets::with_mode(
                5,
                FlowBalanceMode::FiveTuple,
                vec![
                    WanTargetCandidate::from_target(&t1, 1),
                    WanTargetCandidate::from_target(&t2_reanchored, 2),
                ],
            )],
            Vec::new(),
        );
        assert_eq!(publish(&v4, &v6, &reanchored).await.unwrap(), PublishOutcome::TargetsChanged);

        // 7. Mixed batch (v4 WeightsChanged + v6 TargetsChanged) escalates to TargetsChanged.
        let mixed = WanTargetBatch::new(
            vec![FlowWanTargets::with_mode(
                5,
                FlowBalanceMode::FiveTuple,
                vec![
                    WanTargetCandidate::from_target(&t1, 2),
                    WanTargetCandidate::from_target(&t2_reanchored, 1),
                ],
            )],
            vec![FlowWanTargets::with_mode(
                5,
                FlowBalanceMode::FiveTuple,
                vec![WanTargetCandidate::from_target(&WanRouteTarget::link(4, dummy_v6(21)), 1)],
            )],
        );
        assert_eq!(publish(&v4, &v6, &mixed).await.unwrap(), PublishOutcome::TargetsChanged);
    }
}
