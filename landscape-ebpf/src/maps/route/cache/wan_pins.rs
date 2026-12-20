//! Maintain reverse static-NAT routes off the packet path. Only the two
//! five-tuple tables receive WAN pins. The shared LAN cache is untouched.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use landscape_common::concurrency::spawn_named_thread;

use super::{
    BucketSeqGuard, RT_CACHE_BUCKETS, RT_CACHE_OFF_V4_L2, RT_CACHE_OFF_V6_L2, RT_CACHE_TBL_V4_L2,
    RT_CACHE_TBL_V6_L2, RT_CACHE_WAYS, RT_SLOT_FLAG_HAS_MAC, RT_SLOT_FLAG_XDP_REDIRECT, RouteCache,
    RtCacheCtrlState, RtCacheSlotV4, RtCacheSlotV6, active_gen,
};
use crate::chain::stage::StageFamily;
use crate::maps::{LandscapeMapPath, redirect_able};

const QUIET: Duration = Duration::from_millis(100);
const MAX_WAIT: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PinBinding {
    pub ifindex: u32,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub has_mac: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    ifindex: u32,
    has_mac: bool,
    redirect: bool,
}

#[derive(Default)]
struct Change {
    // Keep every displaced interface during A -> B -> C. None means the
    // original binding has no live NAT stage to migrate with it.
    retired: HashMap<u32, Option<PinBinding>>,
    current: Option<PinBinding>,
}

impl Change {
    fn replace(&mut self, old: Option<PinBinding>, new: Option<PinBinding>, nat_live: bool) {
        if let Some(old) = old {
            self.retired.insert(old.ifindex, nat_live.then_some(old));
        }
        self.current = new;
    }

    fn target(&self, old: u32) -> Option<Target> {
        let previous = self.retired.get(&old).copied().flatten()?;
        let current = self.current?;
        (previous.address == current.address && previous.prefix_len == current.prefix_len)
            .then_some(Target {
                ifindex: current.ifindex,
                has_mac: current.has_mac,
                redirect: false,
            })
    }
}

#[derive(Default)]
pub(super) struct Pending {
    changes: HashMap<(StageFamily, u16), Change>,
    deadline: Option<Instant>,
}

impl RouteCache {
    /// Before republishing an ifindex, retire any earlier use of that exact
    /// slot. Once published, old and freshly learned tuples are indistinguishable.
    pub(crate) fn prepare_wan_binding(
        &self,
        family: StageFamily,
        chain: u16,
        ifindex: u32,
        address_changed: bool,
    ) {
        if chain == 0 {
            return;
        }
        let mut pending = self.wan_pins.lock().unwrap();
        let mut reused = false;
        if let Some(change) = pending.changes.get_mut(&(family, chain)) {
            // The old address has been unpublished. A flush racing the new
            // root publication must not migrate anything to the old binding.
            change.current = None;
            reused = change.retired.remove(&ifindex).is_some();
        }
        if reused || address_changed {
            self.retire_pins(family, chain, Some(ifindex));
        }
    }

    // TODO: Once the WAN link lifecycle reports completed per-family transitions,
    // trigger pin maintenance after old ingress is withdrawn. Keep the last
    // binding across observe-before-bind and failed unbinds so cleanup can
    // still find its pins. Revisit whether the debounce worker is needed then.
    pub(crate) fn wan_binding_changed(
        self: &Arc<Self>,
        paths: &Arc<LandscapeMapPath>,
        family: StageFamily,
        chain: u16,
        old: Option<PinBinding>,
        new: Option<PinBinding>,
        nat_live: bool,
    ) {
        if chain == 0 || old == new {
            return;
        }
        let mut pending = self.wan_pins.lock().unwrap();
        // The same address can switch between Ethernet and PPP without a
        // trie change. Only the header requirement changes for existing pins.
        if let (Some(old), Some(new)) = (old, new)
            && old.ifindex == new.ifindex
            && old.address == new.address
            && old.prefix_len == new.prefix_len
            && old.has_mac != new.has_mac
        {
            self.scan_wan_pins(family, |id, idx| {
                (id == chain && idx == new.ifindex).then_some(Action::SetHasMac(new.has_mac))
            });
        }
        // Same-interface address changes were handled before publication.
        let displaced = old.filter(|o| new.is_none_or(|n| n.ifindex != o.ifindex));
        let key = (family, chain);
        if displaced.is_none() && !pending.changes.contains_key(&key) {
            return;
        }
        pending.changes.entry(key).or_default().replace(displaced, new, nat_live);
        let now = Instant::now();
        if pending.deadline.replace(now + QUIET).is_some() {
            return;
        }

        // At most one short-lived worker per shared cache, including when the
        // caller is a synchronous teardown path outside a Tokio runtime.
        let cache = Arc::clone(self);
        let worker_paths = Arc::clone(paths);
        let result = spawn_named_thread("ld-wan-pins", move || {
            loop {
                let delay = {
                    let mut batch = cache.wan_pins.lock().unwrap();
                    let until = batch.deadline.unwrap().min(now + MAX_WAIT);
                    if Instant::now() >= until {
                        cache.flush_pins(&worker_paths, &mut batch);
                        return;
                    }
                    until.saturating_duration_since(Instant::now())
                };
                std::thread::sleep(delay);
            }
        });
        if let Err(error) = result {
            tracing::warn!(%error, "running WAN pin maintenance inline");
            self.flush_pins(paths, &mut pending);
        }
    }

    #[cfg(test)]
    pub(crate) fn wait_for_wan_pins(&self) {
        let until = Instant::now() + Duration::from_secs(3);
        while self.wan_pins.lock().unwrap().deadline.is_some() {
            assert!(Instant::now() < until, "WAN pin maintenance timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A chain ID or conntrack map can be reused immediately after teardown.
    /// Cancel queued moves and expire even pins that have already moved.
    pub(crate) fn forget_wan_family(&self, family: StageFamily, chain: u16) {
        if chain == 0 {
            return;
        }
        let mut pending = self.wan_pins.lock().unwrap();
        pending.changes.remove(&(family, chain));
        self.retire_pins(family, chain, None);
    }

    /// Retire every WAN return-path pin in `family` across all chains and
    /// reclaim their `pin_mask` bits, leaving the other address family,
    /// global `wan_gen`, and LAN cache untouched.
    pub(crate) fn forget_wan_pins_for_family(&self, family: StageFamily) {
        let mut pending = self.wan_pins.lock().unwrap();
        pending.changes.retain(|&(f, _), _| f != family);
        self.scan_wan_pins(family, |_, _| Some(Action::Invalidate));
    }

    fn retire_pins(&self, family: StageFamily, chain: u16, ifindex: Option<u32>) {
        self.scan_wan_pins(family, |id, idx| {
            (id == chain && ifindex.is_none_or(|i| idx == i)).then_some(Action::Invalidate)
        });
    }

    fn scan_wan_pins(&self, family: StageFamily, action: impl Fn(u16, u32) -> Option<Action>) {
        // SAFETY: both mappings are owned by self and remain live throughout the scan.
        unsafe { scan(self.ctrl_ptr, self.arena_ptr, family, action) }
    }

    fn flush_pins(&self, paths: &LandscapeMapPath, pending: &mut Pending) {
        // Serialize publication and scans. In particular a close or an ifindex
        // reuse cannot race a detached snapshot of an older migration.
        for family in StageFamily::ALL {
            let mut actions = HashMap::new();
            for (&(f, chain), change) in &pending.changes {
                if f != family {
                    continue;
                }
                for &old in change.retired.keys() {
                    if change.current.is_some_and(|c| c.ifindex == old) {
                        continue;
                    }
                    let action = change.target(old).map_or(Action::Invalidate, Action::Move);
                    actions.insert((chain, old), action);
                }
            }
            if actions.is_empty() {
                continue;
            }
            // Use the same interface locks as redirect toggles, in a stable order.
            let mut interfaces: Vec<_> = actions
                .values()
                .filter_map(|a| match a {
                    Action::Move(t) => Some(t.ifindex),
                    Action::Invalidate | Action::SetHasMac(_) => None,
                })
                .collect();
            interfaces.sort_unstable();
            interfaces.dedup();
            let locks: Vec<_> =
                interfaces.iter().map(|&i| self.redirect_sync.iface_lock(i)).collect();
            let _guards: Vec<_> = locks.iter().map(|l| l.lock().unwrap()).collect();
            if !interfaces.is_empty() {
                let able = redirect_able::batch_query_xdp_redirect_able(paths, &interfaces);
                for action in actions.values_mut() {
                    if let Action::Move(t) = action {
                        t.redirect = able.get(&t.ifindex).copied().unwrap_or(false);
                    }
                }
            }
            self.scan_wan_pins(family, |id, idx| actions.get(&(id, idx)).copied());
        }
        *pending = Pending::default();
    }
}

#[derive(Clone, Copy)]
enum Action {
    Invalidate,
    SetHasMac(bool),
    Move(Target),
}

/// Caller keeps the two mappings alive. Writers share the BPF bucket seqlock.
/// A zero slot generation is always stale; clearing the slot's `pin_mask` bit
/// immediately returns it to the LAN eviction pool while leaving the tag and
/// L2 counts intact for BPF reuse.
unsafe fn scan(
    ctrl: *mut RtCacheCtrlState,
    arena: *mut u8,
    family: StageFamily,
    action: impl Fn(u16, u32) -> Option<Action>,
) {
    let (table, base) = match family {
        StageFamily::V4 => (RT_CACHE_TBL_V4_L2, RT_CACHE_OFF_V4_L2),
        StageFamily::V6 => (RT_CACHE_TBL_V6_L2, RT_CACHE_OFF_V6_L2),
    };
    let visit = |b: usize| unsafe {
        let bucket = &raw mut (*ctrl).buckets[table * RT_CACHE_BUCKETS + b];
        let seq = AtomicU64::from_ptr(&raw mut (*bucket).seq);
        let s = seq.load(Ordering::Acquire);
        if s & 1 != 0 {
            return false;
        }
        let mut pins = (s >> 56) as u8;
        if pins == 0 {
            return true;
        }
        let mut guard = None;
        let wan_gen = AtomicU32::from_ptr(&raw mut (*ctrl).cfg.wan_gen);
        let tags = AtomicU64::from_ptr(&raw mut (*bucket).tags).load(Ordering::Relaxed);
        while pins != 0 {
            let way = pins.trailing_zeros() as usize;
            pins &= pins - 1;
            if tags >> (8 * way) & 0x80 == 0 {
                continue;
            }
            let index = b * RT_CACHE_WAYS + way;
            macro_rules! fields {
                ($slot:ty) => {{
                    let sl = arena.add(base).cast::<$slot>().add(index);
                    (
                        AtomicU16::from_ptr(&raw mut (*sl).link_chain_id).load(Ordering::Relaxed),
                        AtomicU32::from_ptr(&raw mut (*sl).ifindex),
                        AtomicU32::from_ptr(&raw mut (*sl).slot_gen),
                        AtomicU8::from_ptr(&raw mut (*sl).flags),
                    )
                }};
            }
            let (chain, iface, gen_id, flags) = match family {
                StageFamily::V4 => fields!(RtCacheSlotV4),
                StageFamily::V6 => fields!(RtCacheSlotV6),
            };
            let Some(update) = action(chain, iface.load(Ordering::Relaxed)) else {
                continue;
            };
            // Only lock buckets with a matching pin. Validate the entire
            // snapshot before writing, including the pin mask and slot key.
            if guard.is_none() {
                let Some(lock) = BucketSeqGuard::try_lock(seq) else {
                    return false;
                };
                if lock.locked_base != s {
                    return false;
                }
                guard = Some(lock);
            }
            // A global reset leaves pin bits in place. Reclaim matching stale
            // slots instead of moving them or treating them as live LAN slots.
            let update =
                if gen_id.load(Ordering::Relaxed) == active_gen(wan_gen.load(Ordering::Acquire)) {
                    update
                } else {
                    Action::Invalidate
                };
            match update {
                Action::Invalidate => {
                    gen_id.store(0, Ordering::Relaxed);
                    guard.as_mut().unwrap().clear_pin(way);
                }
                Action::SetHasMac(has_mac) => {
                    let mut fl = flags.load(Ordering::Relaxed) & !RT_SLOT_FLAG_HAS_MAC;
                    if has_mac {
                        fl |= RT_SLOT_FLAG_HAS_MAC;
                    }
                    flags.store(fl, Ordering::Relaxed);
                }
                Action::Move(t) => {
                    let mut fl = flags.load(Ordering::Relaxed)
                        & !(RT_SLOT_FLAG_HAS_MAC | RT_SLOT_FLAG_XDP_REDIRECT);
                    if t.has_mac {
                        fl |= RT_SLOT_FLAG_HAS_MAC;
                    }
                    if t.redirect {
                        fl |= RT_SLOT_FLAG_XDP_REDIRECT;
                    }
                    flags.store(fl, Ordering::Relaxed);
                    iface.store(t.ifindex, Ordering::Relaxed);
                }
            }
        }
        guard.is_some() || seq.load(Ordering::Acquire) == s
    };
    let mut busy: Vec<_> = (0..RT_CACHE_BUCKETS).filter(|&b| !visit(b)).collect();
    for ms in [1, 2, 4] {
        if busy.is_empty() {
            return;
        }
        std::thread::sleep(Duration::from_millis(ms));
        busy.retain(|&b| !visit(b));
    }
    if !busy.is_empty() {
        tracing::warn!(?family, buckets = busy.len(), "WAN pin scan still contended");
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::super::{LAN_CACHE, Route4CacheValue, Route6CacheValue, WAN_CACHE};
    use super::*;
    use crate::test_support::isolated_pin_root;

    fn pin_count(cache: &RouteCache, table: usize) -> u32 {
        (0..RT_CACHE_BUCKETS)
            .map(|b| unsafe {
                let seq = &raw mut (*cache.ctrl_ptr).buckets[table * RT_CACHE_BUCKETS + b].seq;
                (AtomicU64::from_ptr(seq).load(Ordering::Acquire) >> 56).count_ones()
            })
            .sum()
    }

    #[test]
    fn forgetting_wan_family_after_cache_reset_releases_stale_pin_mask() {
        let cache = RouteCache::new().unwrap();
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = Ipv4Addr::new(203, 0, 113, 4);
        let chain = 23;
        cache.put_v4_l2(
            WAN_CACHE,
            local,
            remote,
            8080,
            60000,
            6,
            Route4CacheValue {
                ifindex: 7,
                link_chain_id: chain,
                ..Default::default()
            },
        );
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V4_L2), 1);

        cache.invalidate_lan();
        cache.invalidate_wan();
        assert!(cache.lookup_v4_l2(Some(WAN_CACHE), local, remote, 8080, 60000, 6).is_none());

        cache.forget_wan_family(StageFamily::V4, chain);
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V4_L2), 0, "stale pin still occupies a way");
    }

    #[test]
    fn burst_moves_only_displaced_pins_to_the_final_egress() {
        let root = isolated_pin_root("wan-pin-burst");
        let paths = LandscapeMapPath::from_root(&root);
        let _map = redirect_able::init_xdp_redirect_able(&paths.xdp_redirect_able).unwrap();
        assert!(redirect_able::set_xdp_redirect_able(&paths, 28, true));
        let cache = RouteCache::new().unwrap();
        let epochs = (cache.wan_gen_for_test(), cache.lan_epoch_for_test());
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = Ipv4Addr::new(203, 0, 113, 4);
        let pin = |ifindex, link_chain_id| Route4CacheValue {
            ifindex,
            link_chain_id,
            mark_value: 29,
            qos: 3,
            is_pinned: 1,
            ..Default::default()
        };
        for (port, val) in [(1, pin(15, 7)), (2, pin(23, 7)), (3, pin(15, 8)), (4, pin(28, 7))] {
            cache.put_v4_l2(WAN_CACHE, local, remote, 8080, port, 6, val);
        }
        cache.put_v4_l2(LAN_CACHE, local, remote, 8080, 5, 6, pin(15, 7));

        let bind = |ifindex| {
            Some(PinBinding {
                ifindex,
                address: Ipv4Addr::new(192, 0, 2, 1).into(),
                prefix_len: 32,
                has_mac: ifindex == 28,
            })
        };
        let mut pending = cache.wan_pins.lock().unwrap();
        let change = pending.changes.entry((StageFamily::V4, 7)).or_default();
        change.replace(bind(15), None, true);
        change.replace(None, bind(23), true);
        change.replace(bind(23), bind(28), true);
        cache.flush_pins(&paths, &mut pending);

        let lookup =
            |port| cache.lookup_v4_l2(Some(WAN_CACHE), local, remote, 8080, port, 6).unwrap();
        let migrated = Route4CacheValue { has_mac: 1, xdp_redirect_able: 1, ..pin(28, 7) };
        assert_eq!(lookup(1), migrated);
        assert_eq!(lookup(2), migrated);
        assert_eq!(lookup(3), pin(15, 8));
        assert_eq!(lookup(4), pin(28, 7));
        assert_eq!(
            cache.lookup_v4_l2(Some(LAN_CACHE), local, remote, 8080, 5, 6).unwrap().ifindex,
            15
        );
        assert_eq!(epochs, (cache.wan_gen_for_test(), cache.lan_epoch_for_test()));
    }

    #[test]
    fn changed_prefix_detached_nat_and_reused_ifindex_cannot_migrate_old_pins() {
        let root = isolated_pin_root("wan-pin-retire");
        let paths = LandscapeMapPath::from_root(&root);
        let cache = RouteCache::new().unwrap();
        let local = Ipv6Addr::from(1);
        let remote = Ipv6Addr::from(2);
        let put = |chain| {
            cache.put_v6_l2(
                WAN_CACHE,
                local,
                remote,
                8080,
                chain,
                6,
                Route6CacheValue {
                    ifindex: 15,
                    link_chain_id: chain,
                    ..Default::default()
                },
            )
        };
        let lookup = |chain| cache.lookup_v6_l2(Some(WAN_CACHE), local, remote, 8080, chain, 6);
        let old = PinBinding {
            ifindex: 15,
            address: remote.into(),
            prefix_len: 64,
            has_mac: false,
        };
        for chain in 1..=3 {
            put(chain);
            let new = PinBinding {
                ifindex: 23,
                prefix_len: if chain == 1 { 56 } else { 64 },
                ..old
            };
            cache
                .wan_pins
                .lock()
                .unwrap()
                .changes
                .entry((StageFamily::V6, chain))
                .or_default()
                .replace(Some(old), Some(new), true);
        }
        cache.forget_wan_family(StageFamily::V6, 2);
        assert!(lookup(2).is_none());
        put(2); // Fresh conntrack must not inherit the pending move.
        cache.prepare_wan_binding(StageFamily::V6, 3, 15, false);
        assert!(lookup(3).is_none());
        put(3);
        cache.flush_pins(&paths, &mut cache.wan_pins.lock().unwrap());
        assert!(lookup(1).is_none());
        assert_eq!(lookup(2).unwrap().ifindex, 15);
        assert_eq!(lookup(3).unwrap().ifindex, 15);

        // Clearing chain 2 & 3 leaves zero pin_mask bits across the entire V6 L2 table.
        cache.forget_wan_family(StageFamily::V6, 2);
        cache.forget_wan_family(StageFamily::V6, 3);
        let remaining_pins = pin_count(&cache, RT_CACHE_TBL_V6_L2);
        assert_eq!(remaining_pins, 0, "invalidated WAN pins must clear their pin_mask bits");
    }

    #[test]
    fn targeted_unhealthy_retire_preserves_healthy_wan_live_migration_and_reclaims_pin_mask() {
        let root = isolated_pin_root("wan-pin-targeted-unhealthy");
        let paths = Arc::new(LandscapeMapPath::from_root(&root));
        let _map = redirect_able::init_xdp_redirect_able(&paths.xdp_redirect_able).unwrap();
        assert!(redirect_able::set_xdp_redirect_able(&paths, 20, true));
        assert!(redirect_able::set_xdp_redirect_able(&paths, 21, true));

        let cache = Arc::new(RouteCache::new().unwrap());
        let epochs = (cache.wan_gen_for_test(), cache.lan_epoch_for_test());
        let local4 = Ipv4Addr::new(10, 0, 0, 2);
        let remote4 = Ipv4Addr::new(203, 0, 113, 4);
        let local6 = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2);
        let remote6 = Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 4);

        let v4_pin = |ifindex, chain| Route4CacheValue {
            ifindex,
            link_chain_id: chain,
            has_mac: 1,
            is_pinned: 1,
            ..Default::default()
        };
        let v6_pin = |ifindex, chain| Route6CacheValue {
            ifindex,
            link_chain_id: chain,
            has_mac: 1,
            is_pinned: 1,
            ..Default::default()
        };

        // Chain 2 (WAN1, ifindex 10) and Chain 3 (WAN2, ifindex 11), both dual-stack,
        // plus an outbound LAN L2 entry on WAN1.
        cache.put_v4_l2(WAN_CACHE, local4, remote4, 8080, 1001, 6, v4_pin(10, 2));
        cache.put_v4_l2(WAN_CACHE, local4, remote4, 8080, 1002, 6, v4_pin(11, 3));
        cache.put_v4_l2(LAN_CACHE, local4, remote4, 8080, 1003, 6, v4_pin(10, 2));
        cache.put_v6_l2(WAN_CACHE, local6, remote6, 8080, 2001, 6, v6_pin(10, 2));
        cache.put_v6_l2(WAN_CACHE, local6, remote6, 8080, 2002, 6, v6_pin(11, 3));
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V4_L2), 2);
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V6_L2), 2);

        // (a) Live migration via wan_pins debounce worker moves healthy WAN2 (chain 3)
        // from ifindex 11 -> 21 while leaving WAN1 untouched and wan_gen unchanged.
        let wan2_bind = |ifindex| {
            Some(PinBinding {
                ifindex,
                address: Ipv4Addr::new(198, 51, 100, 2).into(),
                prefix_len: 32,
                has_mac: true,
            })
        };
        cache.wan_binding_changed(&paths, StageFamily::V4, 3, wan2_bind(11), wan2_bind(21), true);
        cache.wait_for_wan_pins();
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 8080, 1002, 6).unwrap(),
            Route4CacheValue { xdp_redirect_able: 1, ..v4_pin(21, 3) }
        );
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 8080, 1001, 6).unwrap().ifindex,
            10
        );
        assert_eq!(epochs, (cache.wan_gen_for_test(), cache.lan_epoch_for_test()));

        // (b) Silent Unhealthy on WAN1 IPv4 retires ONLY (V4, chain 2) and reclaims
        // its pin_mask bit; healthy WAN2 V4, both V6 pins, LAN cache, and wan_gen survive.
        cache.forget_wan_family(StageFamily::V4, 2);
        assert!(cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 8080, 1001, 6).is_none());
        assert_eq!(
            pin_count(&cache, RT_CACHE_TBL_V4_L2),
            1,
            "failing link's pin_mask bit must be reclaimed while healthy WAN2's remains"
        );
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 8080, 1002, 6).unwrap(),
            Route4CacheValue { xdp_redirect_able: 1, ..v4_pin(21, 3) }
        );
        assert_eq!(
            cache.lookup_v4_l2(Some(LAN_CACHE), local4, remote4, 8080, 1003, 6).unwrap().ifindex,
            10
        );
        assert_eq!(
            cache.lookup_v6_l2(Some(WAN_CACHE), local6, remote6, 8080, 2001, 6).unwrap().ifindex,
            10
        );
        assert_eq!(
            cache.lookup_v6_l2(Some(WAN_CACHE), local6, remote6, 8080, 2002, 6).unwrap().ifindex,
            11
        );
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V6_L2), 2);
        assert_eq!(epochs, (cache.wan_gen_for_test(), cache.lan_epoch_for_test()));

        // After WAN1 recovers and learns a fresh pin, subsequent binding migration still works.
        cache.put_v4_l2(WAN_CACHE, local4, remote4, 8080, 1001, 6, v4_pin(10, 2));
        let wan1_bind = |ifindex| {
            Some(PinBinding {
                ifindex,
                address: Ipv4Addr::new(192, 0, 2, 1).into(),
                prefix_len: 32,
                has_mac: true,
            })
        };
        cache.wan_binding_changed(&paths, StageFamily::V4, 2, wan1_bind(10), wan1_bind(20), true);
        cache.wait_for_wan_pins();
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 8080, 1001, 6).unwrap(),
            Route4CacheValue { xdp_redirect_able: 1, ..v4_pin(20, 2) }
        );
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V4_L2), 2);
        assert_eq!(epochs, (cache.wan_gen_for_test(), cache.lan_epoch_for_test()));
    }

    #[test]
    fn forget_wan_pins_for_v6_clears_all_v6_pins_preserves_v4_and_allows_subsequent_migration() {
        let root = isolated_pin_root("wan-pin-forget-v6-family");
        let paths = Arc::new(LandscapeMapPath::from_root(&root));
        let _map = redirect_able::init_xdp_redirect_able(&paths.xdp_redirect_able).unwrap();
        assert!(redirect_able::set_xdp_redirect_able(&paths, 22, true));
        assert!(redirect_able::set_xdp_redirect_able(&paths, 23, true));

        let cache = Arc::new(RouteCache::new().unwrap());
        let epochs = (cache.wan_gen_for_test(), cache.lan_epoch_for_test());
        let local4 = Ipv4Addr::new(10, 0, 0, 3);
        let remote4 = Ipv4Addr::new(203, 0, 113, 9);
        let local6 = Ipv6Addr::new(0xfd00, 0, 0, 2, 0, 0, 0, 3);
        let remote6 = Ipv6Addr::new(0x2001, 0xdb8, 10, 0, 0, 0, 0, 9);

        let v4_pin = |ifindex, chain| Route4CacheValue {
            ifindex,
            link_chain_id: chain,
            has_mac: 1,
            is_pinned: 1,
            ..Default::default()
        };
        let v6_pin = |ifindex, chain| Route6CacheValue {
            ifindex,
            link_chain_id: chain,
            has_mac: 1,
            is_pinned: 1,
            ..Default::default()
        };

        cache.put_v4_l2(WAN_CACHE, local4, remote4, 443, 3001, 6, v4_pin(10, 2));
        cache.put_v4_l2(WAN_CACHE, local4, remote4, 443, 3002, 6, v4_pin(11, 3));
        cache.put_v6_l2(WAN_CACHE, local6, remote6, 443, 4001, 6, v6_pin(10, 2));
        cache.put_v6_l2(WAN_CACHE, local6, remote6, 443, 4002, 6, v6_pin(11, 3));
        cache.put_v6_l2(LAN_CACHE, local6, remote6, 443, 4003, 6, v6_pin(10, 2));
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V4_L2), 2);
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V6_L2), 2);

        // Queue pending migrations in BOTH families to verify V6 retirement drops
        // queued V6 moves without touching queued V4 moves.
        let v6_bind = |ifindex| {
            Some(PinBinding {
                ifindex,
                address: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).into(),
                prefix_len: 64,
                has_mac: true,
            })
        };
        let v4_bind = |ifindex| {
            Some(PinBinding {
                ifindex,
                address: Ipv4Addr::new(198, 51, 100, 3).into(),
                prefix_len: 32,
                has_mac: true,
            })
        };
        {
            let mut pending = cache.wan_pins.lock().unwrap();
            pending.changes.entry((StageFamily::V6, 2)).or_default().replace(
                v6_bind(10),
                v6_bind(22),
                true,
            );
            pending.changes.entry((StageFamily::V4, 3)).or_default().replace(
                v4_bind(11),
                v4_bind(23),
                true,
            );
        }

        // Static NAT6 update retires ALL IPv6 WAN pins & clears cache6 pin_mask,
        // without touching cache4 pins, V6 LAN cache, queued V4 moves, or wan_gen.
        cache.forget_wan_pins_for_family(StageFamily::V6);
        assert!(cache.lookup_v6_l2(Some(WAN_CACHE), local6, remote6, 443, 4001, 6).is_none());
        assert!(cache.lookup_v6_l2(Some(WAN_CACHE), local6, remote6, 443, 4002, 6).is_none());
        assert_eq!(
            pin_count(&cache, RT_CACHE_TBL_V6_L2),
            0,
            "cache6 pin_mask must be completely cleared"
        );
        assert_eq!(
            cache.lookup_v6_l2(Some(LAN_CACHE), local6, remote6, 443, 4003, 6).unwrap().ifindex,
            10
        );
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V4_L2), 2);
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 443, 3001, 6).unwrap().ifindex,
            10
        );
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 443, 3002, 6).unwrap().ifindex,
            11
        );
        assert_eq!(epochs, (cache.wan_gen_for_test(), cache.lan_epoch_for_test()));

        // Flushing pending migrations must still move the queued V4 pin while
        // the cancelled V6 move stays dropped.
        cache.flush_pins(&paths, &mut cache.wan_pins.lock().unwrap());
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 443, 3002, 6).unwrap(),
            Route4CacheValue { xdp_redirect_able: 1, ..v4_pin(23, 3) }
        );
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V6_L2), 0);

        // Fresh IPv6 pins learned after the static NAT6 flush must still be
        // tracked and live-migrated cleanly on subsequent link changes.
        cache.put_v6_l2(WAN_CACHE, local6, remote6, 443, 4001, 6, v6_pin(10, 2));
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V6_L2), 1);
        cache.wan_binding_changed(&paths, StageFamily::V6, 2, v6_bind(10), v6_bind(22), true);
        cache.wait_for_wan_pins();
        assert_eq!(
            cache.lookup_v6_l2(Some(WAN_CACHE), local6, remote6, 443, 4001, 6).unwrap(),
            Route6CacheValue { xdp_redirect_able: 1, ..v6_pin(22, 2) }
        );
        assert_eq!(pin_count(&cache, RT_CACHE_TBL_V6_L2), 1);
        assert_eq!(epochs, (cache.wan_gen_for_test(), cache.lan_epoch_for_test()));
    }
}
