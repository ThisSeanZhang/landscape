//! Unified Route-Cache (`rt_cache_arena` + `rt_cache_ctrl_map`) shared
//! unpinned owner (`RouteCache`), O(1) generation invalidation, `route_trace`
//! inspection, and skeleton test helpers.
//!
//! Neither `rt_cache_arena` (`BPF_MAP_TYPE_ARENA`) nor `rt_cache_ctrl_map`
//! (`BPF_MAP_TYPE_ARRAY`) is pinned in bpffs: `BPF_MAP_TYPE_ARENA` binds
//! `arena->user_vm_start` on the first `mmap` and cannot be safely re-mapped
//! across daemon restarts, while route verdicts are per-boot ephemeral anyway.
//! A single [`RouteCache`] instance creates and `mmap`s both maps once at
//! runtime startup, prefaults the Arena pages, and hands their FDs to every
//! route BPF program via [`RouteCache::reuse_maps`].

use std::fmt;
use std::mem::{align_of, offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd};
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

#[cfg(test)]
use libbpf_rs::{AsRawLibbpf, MapMut, libbpf_sys};
use libbpf_rs::{MapHandle, OpenMapMut};

use crate::bpf_error::{LandscapeEbpfError, LdEbpfResult};
use crate::maps::create_map_handle;
use crate::maps::route::init::{RT_CACHE_ARENA_SPEC, RT_CACHE_CTRL_MAP_SPEC};
#[cfg(test)]
use crate::maps::route::types::RT_SLOT_FLAG_PINNED;
use crate::maps::route::types::{
    RT_CACHE_ARENA_BYTES, RT_CACHE_BUCKETS, RT_CACHE_OFF_V4_L1, RT_CACHE_OFF_V4_L2,
    RT_CACHE_OFF_V6_L1, RT_CACHE_OFF_V6_L2, RT_CACHE_TBL_V4_L1, RT_CACHE_TBL_V4_L2,
    RT_CACHE_TBL_V6_L1, RT_CACHE_TBL_V6_L2, RT_CACHE_WAYS, RT_SLOT_FLAG_HAS_MAC,
    RT_SLOT_FLAG_IS_DOCKER, RT_SLOT_FLAG_XDP_REDIRECT, Route4CacheValue, Route6CacheValue,
    RtCacheCtrlState, RtCacheSlotV4, RtCacheSlotV6,
};

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const WAN_CACHE: u32 = 0;
pub(crate) const LAN_CACHE: u32 = 1;

/// Fixed `bpf_jiffies64()` tick budgets (sized so even `CONFIG_HZ=1000`
/// kernels retain ~131s LAN / ~262s WAN idle lifetime without probing
/// `/boot/config-*`).
const DEFAULT_LAN_TTL_TICKS: u32 = 1 << 17;
const DEFAULT_WAN_TTL_TICKS: u32 = 1 << 18;
const DEFAULT_REFRESH_TICKS: u32 = 64;

/// Seqlock monotonic version mask matching `RT_SEQ_VER_MASK` in `route_cache.h`.
const RT_SEQ_VER_MASK: u64 = (1u64 << 53) - 2;
/// Maximum CAS retries for a contended bucket seqlock before safely falling
/// back to O(1) global LAN generation invalidation.
const SEQLOCK_MAX_ATTEMPTS: usize = 256;

const _: () = assert!(offset_of!(RtCacheSlotV4, slot_gen).is_multiple_of(align_of::<AtomicU32>()));
const _: () = assert!(offset_of!(RtCacheSlotV6, slot_gen).is_multiple_of(align_of::<AtomicU32>()));
const _: () = assert!(size_of::<RtCacheSlotV4>().is_multiple_of(align_of::<AtomicU32>()));
const _: () = assert!(size_of::<RtCacheSlotV6>().is_multiple_of(align_of::<AtomicU32>()));

/// Process-lifetime owner of the unpinned `rt_cache_ctrl_map` (608 KiB) and
/// `rt_cache_arena` (12 MiB) maps and their single persistent userspace `mmap`s.
pub struct RouteCache {
    ctrl_map: MapHandle,
    arena_map: MapHandle,
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    #[cfg(test)]
    write_lock: Mutex<()>,
}

// SAFETY: `MapHandle` owns kernel FDs, while `ctrl_ptr` and `arena_ptr` point
// to `MAP_SHARED` kernel pages valid for the whole lifetime of `RouteCache`.
// Concurrent reads/invalidations use atomic/volatile operations matching the
// kernel BPF programs; test-only seeding serializes writers via `write_lock`.
unsafe impl Send for RouteCache {}
unsafe impl Sync for RouteCache {}

impl fmt::Debug for RouteCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteCache").finish_non_exhaustive()
    }
}

impl Drop for RouteCache {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ctrl_ptr.cast::<libc::c_void>(), size_of::<RtCacheCtrlState>());
            libc::munmap(self.arena_ptr.cast::<libc::c_void>(), RT_CACHE_ARENA_BYTES);
        }
    }
}

impl RouteCache {
    /// Create both unpinned route-cache maps, `mmap` them for the lifetime of
    /// this object, prefault all Arena pages (establishing `user_vm_start`
    /// before any BPF program loads), and initialize `jiffies`-based TTLs.
    pub fn new() -> LdEbpfResult<Self> {
        let arena_map = create_map_handle(&RT_CACHE_ARENA_SPEC)?;
        let ctrl_map = create_map_handle(&RT_CACHE_CTRL_MAP_SPEC)?;

        let arena_raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                RT_CACHE_ARENA_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                arena_map.as_fd().as_raw_fd(),
                0,
            )
        };
        if arena_raw == libc::MAP_FAILED {
            return Err(LandscapeEbpfError::Context {
                context: "mmap rt_cache_arena failed".to_string(),
                source: std::io::Error::last_os_error().into(),
            });
        }

        let ctrl_raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size_of::<RtCacheCtrlState>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                ctrl_map.as_fd().as_raw_fd(),
                0,
            )
        };
        if ctrl_raw == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(arena_raw, RT_CACHE_ARENA_BYTES);
            }
            return Err(LandscapeEbpfError::Context {
                context: "mmap rt_cache_ctrl_map failed".to_string(),
                source: err.into(),
            });
        }

        let arena_ptr = arena_raw.cast::<u8>();
        let ctrl_ptr = ctrl_raw.cast::<RtCacheCtrlState>();
        unsafe {
            init_raw_cache_state(ctrl_ptr, arena_ptr);
        }

        Ok(Self {
            ctrl_map,
            arena_map,
            ctrl_ptr,
            arena_ptr,
            #[cfg(test)]
            write_lock: Mutex::new(()),
        })
    }

    /// Bind an open skeleton's `rt_cache_ctrl_map` and `rt_cache_arena` to
    /// this shared instance before `load()`.
    pub fn reuse_maps(
        &self,
        ctrl: &mut OpenMapMut<'_>,
        arena: &mut OpenMapMut<'_>,
    ) -> LdEbpfResult<()> {
        ctrl.reuse_fd(self.ctrl_map.as_fd()).map_err(|source| LandscapeEbpfError::Context {
            context: "reuse shared rt_cache_ctrl_map fd failed".to_string(),
            source,
        })?;
        arena.reuse_fd(self.arena_map.as_fd()).map_err(|source| LandscapeEbpfError::Context {
            context: "reuse shared rt_cache_arena fd failed".to_string(),
            source,
        })?;
        Ok(())
    }

    /// O(1) LAN verdict cache invalidation (`lan_gen += 1` in shared memory,
    /// zero syscalls, 100% preserving `WAN_PIN` return entries).
    pub fn invalidate_lan(&self) {
        unsafe {
            bump_gen_ptr(&raw mut (*self.ctrl_ptr).cfg.lan_gen);
        }
    }

    /// Selectively invalidate active LAN verdict-cache slots (`L1` and `L2`,
    /// IPv4 and IPv6) whose `remote_addr` is in `ips`, directly via userspace
    /// `mmap` (zero syscalls).
    ///
    /// Unrelated destination IPs (including multi-WAN `FiveTuple` pinned flows)
    /// and all inbound `WAN_PIN` entries (`pbits & (1 << w) != 0`) are strictly
    /// preserved.
    ///
    /// Returns the number of invalidated LAN slots.
    pub fn invalidate_lan_for_remote_ips(&self, ips: &[IpAddr]) -> usize {
        if ips.is_empty() {
            return 0;
        }
        unsafe { invalidate_raw_lan_for_remote_ips(self.ctrl_ptr, self.arena_ptr, ips) }
    }

    /// O(1) WAN return-path cache invalidation (`wan_gen += 1` in shared
    /// memory, zero syscalls, 100% preserving LAN entries).
    pub fn invalidate_wan(&self) {
        unsafe {
            bump_gen_ptr(&raw mut (*self.ctrl_ptr).cfg.wan_gen);
        }
    }

    pub(crate) fn lookup_v4(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv4Addr,
        remote: Ipv4Addr,
    ) -> Option<Route4CacheValue> {
        unsafe { lookup_raw_v4(self.ctrl_ptr, self.arena_ptr, filter_cache_type, local, remote) }
    }

    pub(crate) fn lookup_v6(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv6Addr,
        remote: Ipv6Addr,
    ) -> Option<Route6CacheValue> {
        unsafe { lookup_raw_v6(self.ctrl_ptr, self.arena_ptr, filter_cache_type, local, remote) }
    }

    #[cfg(test)]
    pub(crate) fn put_v4(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        val: Route4CacheValue,
    ) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            put_raw_v4(self.ctrl_ptr, self.arena_ptr, cache_type, local, remote, val);
        }
    }

    #[cfg(test)]
    pub(crate) fn put_v6(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        val: Route6CacheValue,
    ) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            put_raw_v6(self.ctrl_ptr, self.arena_ptr, cache_type, local, remote, val);
        }
    }

    #[cfg(test)]
    #[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_v4_l2(
        &self,
        cache_type: u32,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route4CacheValue,
    ) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            put_raw_v4_l2(
                self.ctrl_ptr,
                self.arena_ptr,
                cache_type,
                local,
                remote,
                local_port,
                remote_port,
                proto,
                val,
            );
        }
    }

    #[cfg(test)]
    #[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_v6_l2(
        &self,
        cache_type: u32,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
        val: Route6CacheValue,
    ) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            put_raw_v6_l2(
                self.ctrl_ptr,
                self.arena_ptr,
                cache_type,
                local,
                remote,
                local_port,
                remote_port,
                proto,
                val,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_v4_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route4CacheValue> {
        unsafe {
            lookup_raw_v4_l2(
                self.ctrl_ptr,
                self.arena_ptr,
                filter_cache_type,
                local,
                remote,
                local_port,
                remote_port,
                proto,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_v6_l2(
        &self,
        filter_cache_type: Option<u32>,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> Option<Route6CacheValue> {
        unsafe {
            lookup_raw_v6_l2(
                self.ctrl_ptr,
                self.arena_ptr,
                filter_cache_type,
                local,
                remote,
                local_port,
                remote_port,
                proto,
            )
        }
    }

    /// Scan active `L2` entries (both outbound `FiveTuple` LAN entries and
    /// inbound `WAN_PIN` entries) matching `(local, remote)`. Uses `l2_cnt_v4[b1]`
    /// for O(1) early exit when no `L2` entries exist for this address pair.
    pub(crate) fn scan_v4_l2_by_pair(
        &self,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        limit: usize,
    ) -> (u32, Vec<L2CacheRecord>) {
        unsafe { scan_raw_v4_l2_by_pair(self.ctrl_ptr, self.arena_ptr, local, remote, limit) }
    }

    /// IPv6 twin of [`Self::scan_v4_l2_by_pair`].
    pub(crate) fn scan_v6_l2_by_pair(
        &self,
        local: Ipv6Addr,
        remote: Ipv6Addr,
        limit: usize,
    ) -> (u32, Vec<L2CacheRecord>) {
        unsafe { scan_raw_v6_l2_by_pair(self.ctrl_ptr, self.arena_ptr, local, remote, limit) }
    }

    #[cfg(test)]
    #[cfg_attr(not(feature = "test-chain"), allow(dead_code))]
    pub(crate) fn count_entries_v4(&self, cache_type: u32) -> usize {
        unsafe { count_raw_entries_v4(self.ctrl_ptr, self.arena_ptr, cache_type) }
    }
}

fn page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

unsafe fn init_raw_cache_state(ctrl_ptr: *mut RtCacheCtrlState, arena_ptr: *mut u8) {
    let ps = page_size();
    for off in (0..RT_CACHE_ARENA_BYTES).step_by(ps) {
        unsafe {
            let p = arena_ptr.add(off);
            let v = std::ptr::read_volatile(p);
            std::ptr::write_volatile(p, v);
        }
    }

    unsafe {
        let cfg = &raw mut (*ctrl_ptr).cfg;
        (*cfg).lan_gen = 0;
        (*cfg).wan_gen = 0;
        (*cfg).lan_ttl = DEFAULT_LAN_TTL_TICKS;
        (*cfg).wan_ttl = DEFAULT_WAN_TTL_TICKS;
        (*cfg).refresh_ticks = DEFAULT_REFRESH_TICKS;
    }
}

unsafe fn bump_gen_ptr(gen_ptr: *mut u32) {
    let atom = unsafe { AtomicU32::from_ptr(gen_ptr) };
    let prev = atom.fetch_add(1, Ordering::AcqRel);
    // Active generation in BPF is `raw == u32::MAX ? 1 : raw + 1`; skip wrap collision.
    if prev.wrapping_add(1) == u32::MAX {
        atom.fetch_add(2, Ordering::AcqRel);
    }
}

struct RemoteIpTargets {
    v4: Vec<u32>,
    v6: Vec<[u8; 16]>,
}

impl RemoteIpTargets {
    fn from_ips(ips: &[IpAddr]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in ips {
            match ip {
                IpAddr::V4(addr) => v4.push(addr.to_bits().to_be()),
                IpAddr::V6(addr) => v6.push(addr.octets()),
            }
        }
        v4.sort_unstable();
        v4.dedup();
        v6.sort_unstable();
        v6.dedup();
        Self { v4, v6 }
    }

    #[inline]
    fn contains_v4(&self, remote_be: u32) -> bool {
        if self.v4.len() <= 16 {
            self.v4.contains(&remote_be)
        } else {
            self.v4.binary_search(&remote_be).is_ok()
        }
    }

    #[inline]
    fn contains_v6(&self, remote: &[u8; 16]) -> bool {
        if self.v6.len() <= 16 {
            self.v6.contains(remote)
        } else {
            self.v6.binary_search(remote).is_ok()
        }
    }
}

/// RAII writer guard for a single 8-way bucket seqlock (`ctrl->seq`).
///
/// Mirrors the lock/unlock protocol of `rt4_write_entry` / `rt6_write_entry`:
/// sets bit 0 via CAS on entry and publishes `(ver + 2) | hand | pbits` with
/// `AcqRel` ordering on drop. BPF writers use non-blocking trylock (`if (s & 1)
/// return`) and BPF readers retry/miss on contention, so userspace holding this
/// guard for a single matched bucket can never deadlock softirq/NAPI datapaths.
struct BucketSeqGuard<'a> {
    seq_atom: &'a AtomicU64,
    locked_base: u64,
}

impl<'a> BucketSeqGuard<'a> {
    fn try_lock(seq_atom: &'a AtomicU64) -> Option<Self> {
        for attempt in 0..SEQLOCK_MAX_ATTEMPTS {
            let s = seq_atom.load(Ordering::Acquire);
            if (s & 1) == 0
                && seq_atom
                    .compare_exchange_weak(s, s | 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return Some(Self { seq_atom, locked_base: s });
            }
            if attempt < 64 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        None
    }

    #[inline]
    fn pbits(&self) -> u8 {
        (self.locked_base >> 56) as u8
    }
}

impl Drop for BucketSeqGuard<'_> {
    fn drop(&mut self) {
        let hand = (self.locked_base >> 53) & 7;
        let pbits = (self.locked_base >> 56) as u8;
        let ver = self.locked_base.wrapping_add(2) & RT_SEQ_VER_MASK;
        let next_s = ver | (hand << 53) | ((pbits as u64) << 56);
        let _ = self.seq_atom.compare_exchange(
            self.locked_base | 1,
            next_s,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }
}

/// Scan only the affected address-family tables (`L1` + `L2`) via shared `mmap`.
/// Each table's control header is 8192 x 16 B = 128 KiB (L2-cache resident), so
/// empty buckets (`tags == 0`) are skipped in microseconds without touching the
/// 12 MiB arena backing pages.
unsafe fn invalidate_raw_lan_for_remote_ips(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    ips: &[IpAddr],
) -> usize {
    let targets = RemoteIpTargets::from_ips(ips);
    let mut invalidated = 0usize;

    if !targets.v4.is_empty() {
        for (tbl, base_off) in
            [(RT_CACHE_TBL_V4_L1, RT_CACHE_OFF_V4_L1), (RT_CACHE_TBL_V4_L2, RT_CACHE_OFF_V4_L2)]
        {
            match unsafe { invalidate_raw_v4_table(ctrl_ptr, arena_ptr, tbl, base_off, &targets) } {
                Ok(n) => invalidated += n,
                Err(()) => {
                    tracing::warn!(
                        "route cache bucket seqlock contention during selective v4 DNS invalidation; falling back to full LAN invalidation"
                    );
                    unsafe {
                        bump_gen_ptr(&raw mut (*ctrl_ptr).cfg.lan_gen);
                    }
                    return invalidated;
                }
            }
        }
    }

    if !targets.v6.is_empty() {
        for (tbl, base_off) in
            [(RT_CACHE_TBL_V6_L1, RT_CACHE_OFF_V6_L1), (RT_CACHE_TBL_V6_L2, RT_CACHE_OFF_V6_L2)]
        {
            match unsafe { invalidate_raw_v6_table(ctrl_ptr, arena_ptr, tbl, base_off, &targets) } {
                Ok(n) => invalidated += n,
                Err(()) => {
                    tracing::warn!(
                        "route cache bucket seqlock contention during selective v6 DNS invalidation; falling back to full LAN invalidation"
                    );
                    unsafe {
                        bump_gen_ptr(&raw mut (*ctrl_ptr).cfg.lan_gen);
                    }
                    return invalidated;
                }
            }
        }
    }

    invalidated
}

/// Scan one 8192-bucket IPv4 table (`V4_L1` or `V4_L2`) and atomically zero
/// `slot_gen` on every live non-pinned LAN slot matching `targets.v4`.
///
/// Clearing only `slot_gen = 0` (leaving `ctrl->tags`, `pbits`, `l2_cnt`, and
/// address fields untouched) matches the exact invariant of `invalidate_lan()`:
/// - BPF lookups immediately miss (`0 != lan_gen`, since `lan_gen >= 1`).
/// - The next write to the same key reuses the slot in place (`l2_cnt` stays exact).
/// - Eviction on a full bucket assigns maximum score `0xffffffff` to `gen != lan_gen`
///   and accurately decrements `l2_cnt_v4[old_b1]` using the preserved address pair.
unsafe fn invalidate_raw_v4_table(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    tbl: usize,
    base_off: usize,
    targets: &RemoteIpTargets,
) -> Result<usize, ()> {
    let lan_gen_atom = unsafe { AtomicU32::from_ptr(&raw mut (*ctrl_ptr).cfg.lan_gen) };
    let mut lan_gen = active_gen(lan_gen_atom.load(Ordering::Acquire));
    let mut invalidated = 0usize;
    let tbl_base = tbl * RT_CACHE_BUCKETS;

    for b in 0..RT_CACHE_BUCKETS {
        let bctrl = unsafe { &raw mut (*ctrl_ptr).buckets[tbl_base + b] };
        let seq_atom = unsafe { AtomicU64::from_ptr(&raw mut (*bctrl).seq) };
        let tags_atom = unsafe { AtomicU64::from_ptr(&raw mut (*bctrl).tags) };
        let bucket_off = base_off + b * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();

        // Phase 1: lock-free seqlock-validated pre-filter.
        let mut needs_lock = false;
        let s1 = seq_atom.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            needs_lock = true;
        } else {
            let tags = tags_atom.load(Ordering::Relaxed);
            if tags != 0 {
                let pbits = (s1 >> 56) as u8;
                for w in 0..RT_CACHE_WAYS {
                    if ((tags >> (w * 8)) & 0x80) == 0 || (pbits & (1u8 << w)) != 0 {
                        continue;
                    }
                    let slot_ptr = unsafe {
                        arena_ptr
                            .add(bucket_off + w * size_of::<RtCacheSlotV4>())
                            .cast::<RtCacheSlotV4>()
                    };
                    let remote_addr =
                        unsafe { std::ptr::read_volatile(&raw const (*slot_ptr).remote_addr) };
                    if !targets.contains_v4(remote_addr) {
                        continue;
                    }
                    let slot_gen = unsafe {
                        AtomicU32::from_ptr(&raw mut (*slot_ptr).slot_gen).load(Ordering::Relaxed)
                    };
                    if slot_gen == lan_gen {
                        needs_lock = true;
                        break;
                    }
                }
            }
            if !needs_lock {
                // Standard seqlock read_seqretry barrier: ensure all preceding Relaxed
                // and volatile loads complete before re-reading `seq` on weakly-ordered
                // architectures (e.g. aarch64).
                fence(Ordering::Acquire);
                if seq_atom.load(Ordering::Relaxed) != s1 {
                    needs_lock = true;
                }
            }
        }

        if !needs_lock {
            continue;
        }

        // Phase 2: serialize against concurrent BPF writers via bucket seqlock,
        // re-verify `pbits` and `remote_addr`, then zero `slot_gen`.
        let Some(guard) = BucketSeqGuard::try_lock(seq_atom) else {
            return Err(());
        };
        lan_gen = active_gen(lan_gen_atom.load(Ordering::Acquire));
        let tags = tags_atom.load(Ordering::Relaxed);
        if tags == 0 {
            continue;
        }
        let pbits = guard.pbits();
        for w in 0..RT_CACHE_WAYS {
            if ((tags >> (w * 8)) & 0x80) == 0 || (pbits & (1u8 << w)) != 0 {
                continue;
            }
            let slot_ptr = unsafe {
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>()
            };
            let remote_addr =
                unsafe { std::ptr::read_volatile(&raw const (*slot_ptr).remote_addr) };
            if !targets.contains_v4(remote_addr) {
                continue;
            }
            let gen_atom = unsafe { AtomicU32::from_ptr(&raw mut (*slot_ptr).slot_gen) };
            if gen_atom.load(Ordering::Relaxed) == lan_gen {
                gen_atom.store(0, Ordering::Release);
                invalidated += 1;
            }
        }
    }

    Ok(invalidated)
}

/// IPv6 twin of [`invalidate_raw_v4_table`] (`V6_L1` or `V6_L2`).
unsafe fn invalidate_raw_v6_table(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    tbl: usize,
    base_off: usize,
    targets: &RemoteIpTargets,
) -> Result<usize, ()> {
    let lan_gen_atom = unsafe { AtomicU32::from_ptr(&raw mut (*ctrl_ptr).cfg.lan_gen) };
    let mut lan_gen = active_gen(lan_gen_atom.load(Ordering::Acquire));
    let mut invalidated = 0usize;
    let tbl_base = tbl * RT_CACHE_BUCKETS;

    for b in 0..RT_CACHE_BUCKETS {
        let bctrl = unsafe { &raw mut (*ctrl_ptr).buckets[tbl_base + b] };
        let seq_atom = unsafe { AtomicU64::from_ptr(&raw mut (*bctrl).seq) };
        let tags_atom = unsafe { AtomicU64::from_ptr(&raw mut (*bctrl).tags) };
        let bucket_off = base_off + b * RT_CACHE_WAYS * size_of::<RtCacheSlotV6>();

        let mut needs_lock = false;
        let s1 = seq_atom.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            needs_lock = true;
        } else {
            let tags = tags_atom.load(Ordering::Relaxed);
            if tags != 0 {
                let pbits = (s1 >> 56) as u8;
                for w in 0..RT_CACHE_WAYS {
                    if ((tags >> (w * 8)) & 0x80) == 0 || (pbits & (1u8 << w)) != 0 {
                        continue;
                    }
                    let slot_ptr = unsafe {
                        arena_ptr
                            .add(bucket_off + w * size_of::<RtCacheSlotV6>())
                            .cast::<RtCacheSlotV6>()
                    };
                    let remote_addr =
                        unsafe { std::ptr::read_volatile(&raw const (*slot_ptr).remote_addr) };
                    if !targets.contains_v6(&remote_addr) {
                        continue;
                    }
                    let slot_gen = unsafe {
                        AtomicU32::from_ptr(&raw mut (*slot_ptr).slot_gen).load(Ordering::Relaxed)
                    };
                    if slot_gen == lan_gen {
                        needs_lock = true;
                        break;
                    }
                }
            }
            if !needs_lock {
                fence(Ordering::Acquire);
                if seq_atom.load(Ordering::Relaxed) != s1 {
                    needs_lock = true;
                }
            }
        }

        if !needs_lock {
            continue;
        }

        let Some(guard) = BucketSeqGuard::try_lock(seq_atom) else {
            return Err(());
        };
        lan_gen = active_gen(lan_gen_atom.load(Ordering::Acquire));
        let tags = tags_atom.load(Ordering::Relaxed);
        if tags == 0 {
            continue;
        }
        let pbits = guard.pbits();
        for w in 0..RT_CACHE_WAYS {
            if ((tags >> (w * 8)) & 0x80) == 0 || (pbits & (1u8 << w)) != 0 {
                continue;
            }
            let slot_ptr = unsafe {
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>()
            };
            let remote_addr =
                unsafe { std::ptr::read_volatile(&raw const (*slot_ptr).remote_addr) };
            if !targets.contains_v6(&remote_addr) {
                continue;
            }
            let gen_atom = unsafe { AtomicU32::from_ptr(&raw mut (*slot_ptr).slot_gen) };
            if gen_atom.load(Ordering::Relaxed) == lan_gen {
                gen_atom.store(0, Ordering::Release);
                invalidated += 1;
            }
        }
    }

    Ok(invalidated)
}

// ── Shared Hash / Slot Core (mirrors `route_cache.h` byte-for-byte) ──

#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

#[inline]
fn hash_v6_pair(a: &[u64; 4]) -> u64 {
    let h0 = mix64(a[0] ^ 0x9e37_79b9_7f4a_7c15) ^ mix64(a[1]);
    let h1 = mix64(a[2] ^ 0xbf58_476d_1ce4_e5b9) ^ mix64(a[3]);
    mix64(h0 ^ h1)
}

#[inline]
fn active_gen(raw: u32) -> u32 {
    if raw == u32::MAX { 1 } else { raw.wrapping_add(1) }
}

#[inline]
fn pack_v4_pair(local: Ipv4Addr, remote: Ipv4Addr) -> (u32, u32, u64) {
    let l = local.to_bits().to_be();
    let r = remote.to_bits().to_be();
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&l.to_ne_bytes());
    bytes[4..].copy_from_slice(&r.to_ne_bytes());
    (l, r, u64::from_ne_bytes(bytes))
}

#[inline]
fn pack_v6_pair(local: Ipv6Addr, remote: Ipv6Addr) -> ([u8; 16], [u8; 16], [u64; 4]) {
    let lb = local.octets();
    let rb = remote.octets();
    let a = [
        u64::from_ne_bytes(lb[0..8].try_into().unwrap()),
        u64::from_ne_bytes(lb[8..16].try_into().unwrap()),
        u64::from_ne_bytes(rb[0..8].try_into().unwrap()),
        u64::from_ne_bytes(rb[8..16].try_into().unwrap()),
    ];
    (lb, rb, a)
}

unsafe fn lookup_raw_v4(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    filter_cache_type: Option<u32>,
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> Option<Route4CacheValue> {
    #[cfg(test)]
    assert_ne!(filter_cache_type, Some(WAN_CACHE), "WAN_CACHE lives in L2; use lookup_v4_l2");
    let (l_be, r_be, pair) = pack_v4_pair(local, remote);
    let h1 = mix64(pair);
    let b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h1 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V4_L1 * RT_CACHE_BUCKETS + b1;

    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire) };
    let pbits = (s >> 56) as u8;
    let tags =
        unsafe { (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed) };

    let bucket_off = RT_CACHE_OFF_V4_L1 + b1 * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w != want_tag {
            continue;
        }
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            )
        };
        if sl.local_addr != l_be || sl.remote_addr != r_be {
            continue;
        }
        let is_pin = (pbits & (1u8 << w)) != 0;
        if sl.slot_gen != if is_pin { wan_gen } else { lan_gen } {
            continue;
        }
        if let Some(ct) = filter_cache_type {
            if ct == WAN_CACHE && !is_pin {
                continue;
            }
            if ct == LAN_CACHE && is_pin {
                continue;
            }
        }
        return Some(Route4CacheValue {
            mark_value: sl.mark_value,
            has_mac: u8::from((sl.flags & RT_SLOT_FLAG_HAS_MAC) != 0),
            is_docker: u8::from((sl.flags & RT_SLOT_FLAG_IS_DOCKER) != 0),
            xdp_redirect_able: u8::from((sl.flags & RT_SLOT_FLAG_XDP_REDIRECT) != 0),
            is_pinned: u8::from(is_pin),
            ifindex: sl.ifindex,
            link_chain_id: sl.link_chain_id,
            qos: 0,
            _pad_tail: [0; 1],
        });
    }
    None
}

unsafe fn lookup_raw_v6(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    filter_cache_type: Option<u32>,
    local: Ipv6Addr,
    remote: Ipv6Addr,
) -> Option<Route6CacheValue> {
    #[cfg(test)]
    assert_ne!(filter_cache_type, Some(WAN_CACHE), "WAN_CACHE lives in L2; use lookup_v6_l2");
    let (lb, rb, a) = pack_v6_pair(local, remote);
    let h1 = hash_v6_pair(&a);
    let b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h1 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V6_L1 * RT_CACHE_BUCKETS + b1;

    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire) };
    let pbits = (s >> 56) as u8;
    let tags =
        unsafe { (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed) };

    let bucket_off = RT_CACHE_OFF_V6_L1 + b1 * RT_CACHE_WAYS * size_of::<RtCacheSlotV6>();
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w != want_tag {
            continue;
        }
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            )
        };
        if sl.local_addr != lb || sl.remote_addr != rb {
            continue;
        }
        let is_pin = (pbits & (1u8 << w)) != 0;
        if sl.slot_gen != if is_pin { wan_gen } else { lan_gen } {
            continue;
        }
        if let Some(ct) = filter_cache_type {
            if ct == WAN_CACHE && !is_pin {
                continue;
            }
            if ct == LAN_CACHE && is_pin {
                continue;
            }
        }
        return Some(Route6CacheValue {
            mark_value: sl.mark_value,
            has_mac: u8::from((sl.flags & RT_SLOT_FLAG_HAS_MAC) != 0),
            is_docker: u8::from((sl.flags & RT_SLOT_FLAG_IS_DOCKER) != 0),
            xdp_redirect_able: u8::from((sl.flags & RT_SLOT_FLAG_XDP_REDIRECT) != 0),
            is_pinned: u8::from(is_pin),
            ifindex: sl.ifindex,
            link_chain_id: sl.link_chain_id,
            qos: 0,
            _pad_tail: [0; 1],
        });
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct L2CacheRecord {
    pub local_port: u16,
    pub remote_port: u16,
    pub proto: u8,
    pub is_pinned: bool,
    pub ifindex: u32,
    pub is_docker: bool,
    pub link_chain_id: u16,
    pub mark_value: u32,
}

#[allow(clippy::too_many_arguments)]
unsafe fn lookup_raw_v4_l2(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    filter_cache_type: Option<u32>,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route4CacheValue> {
    let (l_be, r_be, pair) = pack_v4_pair(local, remote);
    let lp_be = local_port.to_be();
    let rp_be = remote_port.to_be();
    let ports = (lp_be as u32) | ((rp_be as u32) << 16);
    let h1 = mix64(pair);
    let h2 = mix64(h1 ^ (((ports as u64) << 16) | (proto as u64)) ^ 0x9e37_79b9_7f4a_7c15);
    let b2 = (h2 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h2 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V4_L2 * RT_CACHE_BUCKETS + b2;

    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire) };
    let pbits = (s >> 56) as u8;
    let tags =
        unsafe { (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed) };

    let bucket_off = RT_CACHE_OFF_V4_L2 + b2 * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w != want_tag {
            continue;
        }
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            )
        };
        if sl.local_addr != l_be
            || sl.remote_addr != r_be
            || sl.local_port != lp_be
            || sl.remote_port != rp_be
            || sl.proto != proto
        {
            continue;
        }
        let is_pin = (pbits & (1u8 << w)) != 0;
        if sl.slot_gen != if is_pin { wan_gen } else { lan_gen } {
            continue;
        }
        if let Some(ct) = filter_cache_type {
            if ct == WAN_CACHE && !is_pin {
                continue;
            }
            if ct == LAN_CACHE && is_pin {
                continue;
            }
        }
        return Some(Route4CacheValue {
            mark_value: sl.mark_value,
            has_mac: u8::from((sl.flags & RT_SLOT_FLAG_HAS_MAC) != 0),
            is_docker: u8::from((sl.flags & RT_SLOT_FLAG_IS_DOCKER) != 0),
            xdp_redirect_able: u8::from((sl.flags & RT_SLOT_FLAG_XDP_REDIRECT) != 0),
            is_pinned: u8::from(is_pin),
            ifindex: sl.ifindex,
            link_chain_id: sl.link_chain_id,
            qos: 0,
            _pad_tail: [0; 1],
        });
    }
    None
}

#[allow(clippy::too_many_arguments)]
unsafe fn lookup_raw_v6_l2(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    filter_cache_type: Option<u32>,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route6CacheValue> {
    let (lb, rb, a) = pack_v6_pair(local, remote);
    let lp_be = local_port.to_be();
    let rp_be = remote_port.to_be();
    let ports = (lp_be as u32) | ((rp_be as u32) << 16);
    let h1 = hash_v6_pair(&a);
    let h2 = mix64(h1 ^ (((ports as u64) << 16) | (proto as u64)) ^ 0x94d0_49bb_1331_11eb);
    let b2 = (h2 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h2 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V6_L2 * RT_CACHE_BUCKETS + b2;

    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire) };
    let pbits = (s >> 56) as u8;
    let tags =
        unsafe { (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed) };

    let bucket_off = RT_CACHE_OFF_V6_L2 + b2 * RT_CACHE_WAYS * size_of::<RtCacheSlotV6>();
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w != want_tag {
            continue;
        }
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            )
        };
        if sl.local_addr != lb
            || sl.remote_addr != rb
            || sl.local_port != lp_be
            || sl.remote_port != rp_be
            || sl.proto != proto
        {
            continue;
        }
        let is_pin = (pbits & (1u8 << w)) != 0;
        if sl.slot_gen != if is_pin { wan_gen } else { lan_gen } {
            continue;
        }
        if let Some(ct) = filter_cache_type {
            if ct == WAN_CACHE && !is_pin {
                continue;
            }
            if ct == LAN_CACHE && is_pin {
                continue;
            }
        }
        return Some(Route6CacheValue {
            mark_value: sl.mark_value,
            has_mac: u8::from((sl.flags & RT_SLOT_FLAG_HAS_MAC) != 0),
            is_docker: u8::from((sl.flags & RT_SLOT_FLAG_IS_DOCKER) != 0),
            xdp_redirect_able: u8::from((sl.flags & RT_SLOT_FLAG_XDP_REDIRECT) != 0),
            is_pinned: u8::from(is_pin),
            ifindex: sl.ifindex,
            link_chain_id: sl.link_chain_id,
            qos: 0,
            _pad_tail: [0; 1],
        });
    }
    None
}

unsafe fn scan_raw_v4_l2_by_pair(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    limit: usize,
) -> (u32, Vec<L2CacheRecord>) {
    let (l_be, r_be, pair) = pack_v4_pair(local, remote);
    let h1 = mix64(pair);
    let b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let l2_cnt = unsafe {
        (&*(&raw const (*ctrl_ptr).l2_cnt_v4[b1]).cast::<AtomicU32>()).load(Ordering::Acquire)
    };
    if l2_cnt == 0 {
        return (0, Vec::new());
    }

    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });

    let mut total = 0u32;
    let mut records = Vec::new();
    let tbl_base = RT_CACHE_TBL_V4_L2 * RT_CACHE_BUCKETS;
    for b in 0..RT_CACHE_BUCKETS {
        let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[tbl_base + b] };
        let tags =
            unsafe { (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed) };
        if tags == 0 {
            continue;
        }
        let s =
            unsafe { (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire) };
        let pbits = (s >> 56) as u8;
        let bucket_off = RT_CACHE_OFF_V4_L2 + b * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
        for w in 0..RT_CACHE_WAYS {
            if ((tags >> (w * 8)) & 0x80) == 0 {
                continue;
            }
            let sl = unsafe {
                std::ptr::read_volatile(
                    arena_ptr
                        .add(bucket_off + w * size_of::<RtCacheSlotV4>())
                        .cast::<RtCacheSlotV4>(),
                )
            };
            if sl.local_addr != l_be || sl.remote_addr != r_be {
                continue;
            }
            let is_pin = (pbits & (1u8 << w)) != 0;
            if sl.slot_gen != if is_pin { wan_gen } else { lan_gen } {
                continue;
            }
            if !is_pin && sl.ifindex == 0 {
                continue;
            }
            total = total.saturating_add(1);
            if records.len() < limit {
                records.push(L2CacheRecord {
                    local_port: u16::from_be(sl.local_port),
                    remote_port: u16::from_be(sl.remote_port),
                    proto: sl.proto,
                    is_pinned: is_pin,
                    ifindex: sl.ifindex,
                    is_docker: (sl.flags & RT_SLOT_FLAG_IS_DOCKER) != 0,
                    link_chain_id: sl.link_chain_id,
                    mark_value: sl.mark_value,
                });
            }
        }
    }
    (total, records)
}

unsafe fn scan_raw_v6_l2_by_pair(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    limit: usize,
) -> (u32, Vec<L2CacheRecord>) {
    let (lb, rb, a) = pack_v6_pair(local, remote);
    let h1 = hash_v6_pair(&a);
    let b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let l2_cnt = unsafe {
        (&*(&raw const (*ctrl_ptr).l2_cnt_v6[b1]).cast::<AtomicU32>()).load(Ordering::Acquire)
    };
    if l2_cnt == 0 {
        return (0, Vec::new());
    }

    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });

    let mut total = 0u32;
    let mut records = Vec::new();
    let tbl_base = RT_CACHE_TBL_V6_L2 * RT_CACHE_BUCKETS;
    for b in 0..RT_CACHE_BUCKETS {
        let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[tbl_base + b] };
        let tags =
            unsafe { (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed) };
        if tags == 0 {
            continue;
        }
        let s =
            unsafe { (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire) };
        let pbits = (s >> 56) as u8;
        let bucket_off = RT_CACHE_OFF_V6_L2 + b * RT_CACHE_WAYS * size_of::<RtCacheSlotV6>();
        for w in 0..RT_CACHE_WAYS {
            if ((tags >> (w * 8)) & 0x80) == 0 {
                continue;
            }
            let sl = unsafe {
                std::ptr::read_volatile(
                    arena_ptr
                        .add(bucket_off + w * size_of::<RtCacheSlotV6>())
                        .cast::<RtCacheSlotV6>(),
                )
            };
            if sl.local_addr != lb || sl.remote_addr != rb {
                continue;
            }
            let is_pin = (pbits & (1u8 << w)) != 0;
            if sl.slot_gen != if is_pin { wan_gen } else { lan_gen } {
                continue;
            }
            if !is_pin && sl.ifindex == 0 {
                continue;
            }
            total = total.saturating_add(1);
            if records.len() < limit {
                records.push(L2CacheRecord {
                    local_port: u16::from_be(sl.local_port),
                    remote_port: u16::from_be(sl.remote_port),
                    proto: sl.proto,
                    is_pinned: is_pin,
                    ifindex: sl.ifindex,
                    is_docker: (sl.flags & RT_SLOT_FLAG_IS_DOCKER) != 0,
                    link_chain_id: sl.link_chain_id,
                    mark_value: sl.mark_value,
                });
            }
        }
    }
    (total, records)
}

#[cfg(test)]
unsafe fn put_raw_v4(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    cache_type: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    val: Route4CacheValue,
) {
    assert_eq!(cache_type, LAN_CACHE, "WAN_CACHE lives in L2; use put_v4_l2");
    let is_wan = false;
    let (l_be, r_be, pair) = pack_v4_pair(local, remote);
    let h1 = mix64(pair);
    let b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h1 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V4_L1 * RT_CACHE_BUCKETS + b1;

    let lan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.lan_gen });
    let wan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.wan_gen });
    let bctrl = unsafe { &raw mut (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (*bctrl).seq };
    let mut hand = ((s >> 53) & 7) as usize;
    let mut pbits = (s >> 56) as u8;
    let tags = unsafe { (*bctrl).tags };

    let bucket_off = RT_CACHE_OFF_V4_L1 + b1 * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
    let mut hit_way = None;
    let mut empty_way = None;
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w == 0 {
            if empty_way.is_none() {
                empty_way = Some(w);
            }
            continue;
        }
        if tag_w == want_tag {
            let sl = unsafe {
                std::ptr::read_volatile(
                    arena_ptr
                        .add(bucket_off + w * size_of::<RtCacheSlotV4>())
                        .cast::<RtCacheSlotV4>(),
                )
            };
            if sl.local_addr == l_be && sl.remote_addr == r_be {
                hit_way = Some(w);
                break;
            }
        }
    }

    let victim = if let Some(w) = hit_way {
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            )
        };
        let slot_pin = (pbits & (1u8 << w)) != 0 && sl.slot_gen == wan_gen;
        if !is_wan && slot_pin {
            // Preserve live WAN_PIN when seeding competing LAN entry on same IP pair.
            return;
        }
        w
    } else if let Some(w) = empty_way {
        w
    } else {
        let lan_mask = (!pbits) as usize & 0xff;
        let w = if lan_mask != 0 {
            (0..RT_CACHE_WAYS)
                .map(|step| (hand + step) & 7)
                .find(|&cand| (lan_mask & (1 << cand)) != 0)
                .unwrap_or(hand)
        } else {
            hand
        };
        hand = (w + 1) & 7;
        w
    };

    let mut fl = if is_wan { RT_SLOT_FLAG_PINNED } else { 0 };
    if val.has_mac != 0 {
        fl |= RT_SLOT_FLAG_HAS_MAC;
    }
    if val.is_docker != 0 {
        fl |= RT_SLOT_FLAG_IS_DOCKER;
    }
    if val.xdp_redirect_able != 0 {
        fl |= RT_SLOT_FLAG_XDP_REDIRECT;
    }

    let slot = RtCacheSlotV4 {
        local_addr: l_be,
        remote_addr: r_be,
        local_port: 0,
        remote_port: 0,
        proto: 0,
        flags: fl,
        link_chain_id: val.link_chain_id,
        mark_value: val.mark_value,
        ifindex: val.ifindex,
        slot_gen: if is_wan { wan_gen } else { lan_gen },
        last_seen: 0,
    };
    unsafe {
        std::ptr::write_volatile(
            arena_ptr.add(bucket_off + victim * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            slot,
        );
    }

    let shift = victim * 8;
    let next_tags = (tags & !(0xffu64 << shift)) | ((want_tag as u64) << shift);
    if is_wan {
        pbits |= 1u8 << victim;
    } else {
        pbits &= !(1u8 << victim);
    }
    let ver = (s.wrapping_add(2)) & ((1u64 << 53) - 2);
    let next_s = ver | ((hand as u64) << 53) | ((pbits as u64) << 56);
    unsafe {
        (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).store(next_tags, Ordering::Relaxed);
        (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).store(next_s, Ordering::Release);
    }
}

#[cfg(test)]
unsafe fn put_raw_v6(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    cache_type: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    val: Route6CacheValue,
) {
    assert_eq!(cache_type, LAN_CACHE, "WAN_CACHE lives in L2; use put_v6_l2");
    let is_wan = false;
    let (lb, rb, a) = pack_v6_pair(local, remote);
    let h1 = hash_v6_pair(&a);
    let b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h1 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V6_L1 * RT_CACHE_BUCKETS + b1;

    let lan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.lan_gen });
    let wan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.wan_gen });
    let bctrl = unsafe { &raw mut (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (*bctrl).seq };
    let mut hand = ((s >> 53) & 7) as usize;
    let mut pbits = (s >> 56) as u8;
    let tags = unsafe { (*bctrl).tags };

    let bucket_off = RT_CACHE_OFF_V6_L1 + b1 * RT_CACHE_WAYS * size_of::<RtCacheSlotV6>();
    let mut hit_way = None;
    let mut empty_way = None;
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w == 0 {
            if empty_way.is_none() {
                empty_way = Some(w);
            }
            continue;
        }
        if tag_w == want_tag {
            let sl = unsafe {
                std::ptr::read_volatile(
                    arena_ptr
                        .add(bucket_off + w * size_of::<RtCacheSlotV6>())
                        .cast::<RtCacheSlotV6>(),
                )
            };
            if sl.local_addr == lb && sl.remote_addr == rb {
                hit_way = Some(w);
                break;
            }
        }
    }

    let victim = if let Some(w) = hit_way {
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            )
        };
        let slot_pin = (pbits & (1u8 << w)) != 0 && sl.slot_gen == wan_gen;
        if !is_wan && slot_pin {
            return;
        }
        w
    } else if let Some(w) = empty_way {
        w
    } else {
        let lan_mask = (!pbits) as usize & 0xff;
        let w = if lan_mask != 0 {
            (0..RT_CACHE_WAYS)
                .map(|step| (hand + step) & 7)
                .find(|&cand| (lan_mask & (1 << cand)) != 0)
                .unwrap_or(hand)
        } else {
            hand
        };
        hand = (w + 1) & 7;
        w
    };

    let mut fl = if is_wan { RT_SLOT_FLAG_PINNED } else { 0 };
    if val.has_mac != 0 {
        fl |= RT_SLOT_FLAG_HAS_MAC;
    }
    if val.is_docker != 0 {
        fl |= RT_SLOT_FLAG_IS_DOCKER;
    }
    if val.xdp_redirect_able != 0 {
        fl |= RT_SLOT_FLAG_XDP_REDIRECT;
    }

    let slot = RtCacheSlotV6 {
        local_addr: lb,
        remote_addr: rb,
        local_port: 0,
        remote_port: 0,
        proto: 0,
        flags: fl,
        link_chain_id: val.link_chain_id,
        mark_value: val.mark_value,
        ifindex: val.ifindex,
        slot_gen: if is_wan { wan_gen } else { lan_gen },
        last_seen: 0,
        _pad: 0,
    };
    unsafe {
        std::ptr::write_volatile(
            arena_ptr.add(bucket_off + victim * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            slot,
        );
    }

    let shift = victim * 8;
    let next_tags = (tags & !(0xffu64 << shift)) | ((want_tag as u64) << shift);
    if is_wan {
        pbits |= 1u8 << victim;
    } else {
        pbits &= !(1u8 << victim);
    }
    let ver = (s.wrapping_add(2)) & ((1u64 << 53) - 2);
    let next_s = ver | ((hand as u64) << 53) | ((pbits as u64) << 56);
    unsafe {
        (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).store(next_tags, Ordering::Relaxed);
        (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).store(next_s, Ordering::Release);
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
unsafe fn put_raw_v4_l2(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    cache_type: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    val: Route4CacheValue,
) {
    let is_wan = cache_type == WAN_CACHE;
    let (l_be, r_be, pair) = pack_v4_pair(local, remote);
    let lp_be = local_port.to_be();
    let rp_be = remote_port.to_be();
    let ports = (lp_be as u32) | ((rp_be as u32) << 16);
    let h1 = mix64(pair);
    let new_b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let h2 = mix64(h1 ^ (((ports as u64) << 16) | (proto as u64)) ^ 0x9e37_79b9_7f4a_7c15);
    let b2 = (h2 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h2 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V4_L2 * RT_CACHE_BUCKETS + b2;

    let lan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.lan_gen });
    let wan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.wan_gen });
    let bctrl = unsafe { &raw mut (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (*bctrl).seq };
    let mut hand = ((s >> 53) & 7) as usize;
    let mut pbits = (s >> 56) as u8;
    let tags = unsafe { (*bctrl).tags };

    let bucket_off = RT_CACHE_OFF_V4_L2 + b2 * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
    let mut hit_way = None;
    let mut empty_way = None;
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w == 0 {
            if empty_way.is_none() {
                empty_way = Some(w);
            }
            continue;
        }
        if tag_w == want_tag {
            let sl = unsafe {
                std::ptr::read_volatile(
                    arena_ptr
                        .add(bucket_off + w * size_of::<RtCacheSlotV4>())
                        .cast::<RtCacheSlotV4>(),
                )
            };
            if sl.local_addr == l_be
                && sl.remote_addr == r_be
                && sl.local_port == lp_be
                && sl.remote_port == rp_be
                && sl.proto == proto
            {
                hit_way = Some(w);
                break;
            }
        }
    }

    let mut was_occupied = false;
    let mut old_b1 = 0usize;
    let victim = if let Some(w) = hit_way {
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            )
        };
        let slot_pin = (pbits & (1u8 << w)) != 0 && sl.slot_gen == wan_gen;
        if !is_wan && slot_pin {
            return;
        }
        was_occupied = true;
        old_b1 = new_b1;
        w
    } else if let Some(w) = empty_way {
        w
    } else {
        let lan_mask = (!pbits) as usize & 0xff;
        let w = if lan_mask != 0 {
            (0..RT_CACHE_WAYS)
                .map(|step| (hand + step) & 7)
                .find(|&cand| (lan_mask & (1 << cand)) != 0)
                .unwrap_or(hand)
        } else {
            hand
        };
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            )
        };
        let mut old_bytes = [0u8; 8];
        old_bytes[..4].copy_from_slice(&sl.local_addr.to_ne_bytes());
        old_bytes[4..].copy_from_slice(&sl.remote_addr.to_ne_bytes());
        old_b1 = (mix64(u64::from_ne_bytes(old_bytes)) as usize) & (RT_CACHE_BUCKETS - 1);
        was_occupied = true;
        hand = (w + 1) & 7;
        w
    };

    let mut fl = if is_wan { RT_SLOT_FLAG_PINNED } else { 0 };
    if val.has_mac != 0 {
        fl |= RT_SLOT_FLAG_HAS_MAC;
    }
    if val.is_docker != 0 {
        fl |= RT_SLOT_FLAG_IS_DOCKER;
    }
    if val.xdp_redirect_able != 0 {
        fl |= RT_SLOT_FLAG_XDP_REDIRECT;
    }

    let slot = RtCacheSlotV4 {
        local_addr: l_be,
        remote_addr: r_be,
        local_port: lp_be,
        remote_port: rp_be,
        proto,
        flags: fl,
        link_chain_id: val.link_chain_id,
        mark_value: val.mark_value,
        ifindex: val.ifindex,
        slot_gen: if is_wan { wan_gen } else { lan_gen },
        last_seen: 0,
    };
    unsafe {
        std::ptr::write_volatile(
            arena_ptr.add(bucket_off + victim * size_of::<RtCacheSlotV4>()).cast::<RtCacheSlotV4>(),
            slot,
        );
    }

    let shift = victim * 8;
    let next_tags = (tags & !(0xffu64 << shift)) | ((want_tag as u64) << shift);
    if is_wan {
        pbits |= 1u8 << victim;
    } else {
        pbits &= !(1u8 << victim);
    }
    let ver = (s.wrapping_add(2)) & ((1u64 << 53) - 2);
    let next_s = ver | ((hand as u64) << 53) | ((pbits as u64) << 56);
    unsafe {
        if !was_occupied || old_b1 != new_b1 {
            (&*(&raw const (*ctrl_ptr).l2_cnt_v4[new_b1]).cast::<AtomicU32>())
                .fetch_add(1, Ordering::Relaxed);
        }
        (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).store(next_tags, Ordering::Relaxed);
        (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).store(next_s, Ordering::Release);
        if was_occupied && old_b1 != new_b1 {
            (&*(&raw const (*ctrl_ptr).l2_cnt_v4[old_b1]).cast::<AtomicU32>())
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
unsafe fn put_raw_v6_l2(
    ctrl_ptr: *mut RtCacheCtrlState,
    arena_ptr: *mut u8,
    cache_type: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    val: Route6CacheValue,
) {
    let is_wan = cache_type == WAN_CACHE;
    let (lb, rb, a) = pack_v6_pair(local, remote);
    let lp_be = local_port.to_be();
    let rp_be = remote_port.to_be();
    let ports = (lp_be as u32) | ((rp_be as u32) << 16);
    let h1 = hash_v6_pair(&a);
    let new_b1 = (h1 as usize) & (RT_CACHE_BUCKETS - 1);
    let h2 = mix64(h1 ^ (((ports as u64) << 16) | (proto as u64)) ^ 0x94d0_49bb_1331_11eb);
    let b2 = (h2 as usize) & (RT_CACHE_BUCKETS - 1);
    let want_tag = ((h2 >> 56) as u8) | 0x80;
    let flat_idx = RT_CACHE_TBL_V6_L2 * RT_CACHE_BUCKETS + b2;

    let lan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.lan_gen });
    let wan_gen = active_gen(unsafe { (*ctrl_ptr).cfg.wan_gen });
    let bctrl = unsafe { &raw mut (*ctrl_ptr).buckets[flat_idx] };
    let s = unsafe { (*bctrl).seq };
    let mut hand = ((s >> 53) & 7) as usize;
    let mut pbits = (s >> 56) as u8;
    let tags = unsafe { (*bctrl).tags };

    let bucket_off = RT_CACHE_OFF_V6_L2 + b2 * RT_CACHE_WAYS * size_of::<RtCacheSlotV6>();
    let mut hit_way = None;
    let mut empty_way = None;
    for w in 0..RT_CACHE_WAYS {
        let tag_w = ((tags >> (w * 8)) & 0xff) as u8;
        if tag_w == 0 {
            if empty_way.is_none() {
                empty_way = Some(w);
            }
            continue;
        }
        if tag_w == want_tag {
            let sl = unsafe {
                std::ptr::read_volatile(
                    arena_ptr
                        .add(bucket_off + w * size_of::<RtCacheSlotV6>())
                        .cast::<RtCacheSlotV6>(),
                )
            };
            if sl.local_addr == lb
                && sl.remote_addr == rb
                && sl.local_port == lp_be
                && sl.remote_port == rp_be
                && sl.proto == proto
            {
                hit_way = Some(w);
                break;
            }
        }
    }

    let mut was_occupied = false;
    let mut old_b1 = 0usize;
    let victim = if let Some(w) = hit_way {
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            )
        };
        let slot_pin = (pbits & (1u8 << w)) != 0 && sl.slot_gen == wan_gen;
        if !is_wan && slot_pin {
            return;
        }
        was_occupied = true;
        old_b1 = new_b1;
        w
    } else if let Some(w) = empty_way {
        w
    } else {
        let lan_mask = (!pbits) as usize & 0xff;
        let w = if lan_mask != 0 {
            (0..RT_CACHE_WAYS)
                .map(|step| (hand + step) & 7)
                .find(|&cand| (lan_mask & (1 << cand)) != 0)
                .unwrap_or(hand)
        } else {
            hand
        };
        let sl = unsafe {
            std::ptr::read_volatile(
                arena_ptr.add(bucket_off + w * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            )
        };
        let old_a = [
            u64::from_ne_bytes(sl.local_addr[..8].try_into().unwrap()),
            u64::from_ne_bytes(sl.local_addr[8..16].try_into().unwrap()),
            u64::from_ne_bytes(sl.remote_addr[..8].try_into().unwrap()),
            u64::from_ne_bytes(sl.remote_addr[8..16].try_into().unwrap()),
        ];
        old_b1 = (hash_v6_pair(&old_a) as usize) & (RT_CACHE_BUCKETS - 1);
        was_occupied = true;
        hand = (w + 1) & 7;
        w
    };

    let mut fl = if is_wan { RT_SLOT_FLAG_PINNED } else { 0 };
    if val.has_mac != 0 {
        fl |= RT_SLOT_FLAG_HAS_MAC;
    }
    if val.is_docker != 0 {
        fl |= RT_SLOT_FLAG_IS_DOCKER;
    }
    if val.xdp_redirect_able != 0 {
        fl |= RT_SLOT_FLAG_XDP_REDIRECT;
    }

    let slot = RtCacheSlotV6 {
        local_addr: lb,
        remote_addr: rb,
        local_port: lp_be,
        remote_port: rp_be,
        proto,
        flags: fl,
        link_chain_id: val.link_chain_id,
        mark_value: val.mark_value,
        ifindex: val.ifindex,
        slot_gen: if is_wan { wan_gen } else { lan_gen },
        last_seen: 0,
        _pad: 0,
    };
    unsafe {
        std::ptr::write_volatile(
            arena_ptr.add(bucket_off + victim * size_of::<RtCacheSlotV6>()).cast::<RtCacheSlotV6>(),
            slot,
        );
    }

    let shift = victim * 8;
    let next_tags = (tags & !(0xffu64 << shift)) | ((want_tag as u64) << shift);
    if is_wan {
        pbits |= 1u8 << victim;
    } else {
        pbits &= !(1u8 << victim);
    }
    let ver = (s.wrapping_add(2)) & ((1u64 << 53) - 2);
    let next_s = ver | ((hand as u64) << 53) | ((pbits as u64) << 56);
    unsafe {
        if !was_occupied || old_b1 != new_b1 {
            (&*(&raw const (*ctrl_ptr).l2_cnt_v6[new_b1]).cast::<AtomicU32>())
                .fetch_add(1, Ordering::Relaxed);
        }
        (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).store(next_tags, Ordering::Relaxed);
        (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).store(next_s, Ordering::Release);
        if was_occupied && old_b1 != new_b1 {
            (&*(&raw const (*ctrl_ptr).l2_cnt_v6[old_b1]).cast::<AtomicU32>())
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
#[cfg_attr(not(feature = "test-chain"), allow(dead_code))]
unsafe fn count_raw_entries_v4(
    ctrl_ptr: *const RtCacheCtrlState,
    arena_ptr: *const u8,
    cache_type: u32,
) -> usize {
    let want_pin = cache_type == WAN_CACHE;
    let lan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.lan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let wan_gen = active_gen(unsafe {
        (&*(&raw const (*ctrl_ptr).cfg.wan_gen).cast::<AtomicU32>()).load(Ordering::Acquire)
    });
    let mut count = 0usize;
    let tables: &[(usize, usize)] = if want_pin {
        &[(RT_CACHE_TBL_V4_L2, RT_CACHE_OFF_V4_L2)]
    } else {
        &[(RT_CACHE_TBL_V4_L1, RT_CACHE_OFF_V4_L1), (RT_CACHE_TBL_V4_L2, RT_CACHE_OFF_V4_L2)]
    };
    for &(tbl, base_off) in tables {
        for b1 in 0..RT_CACHE_BUCKETS {
            let flat_idx = tbl * RT_CACHE_BUCKETS + b1;
            let bctrl = unsafe { &raw const (*ctrl_ptr).buckets[flat_idx] };
            let tags = unsafe {
                (&*(&raw const (*bctrl).tags).cast::<AtomicU64>()).load(Ordering::Relaxed)
            };
            if tags == 0 {
                continue;
            }
            let s = unsafe {
                (&*(&raw const (*bctrl).seq).cast::<AtomicU64>()).load(Ordering::Acquire)
            };
            let pbits = (s >> 56) as u8;
            let bucket_off = base_off + b1 * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
            for w in 0..RT_CACHE_WAYS {
                if ((tags >> (w * 8)) & 0xff) == 0 {
                    continue;
                }
                let is_pin = (pbits & (1u8 << w)) != 0;
                if is_pin != want_pin {
                    continue;
                }
                let sl = unsafe {
                    std::ptr::read_volatile(
                        arena_ptr
                            .add(bucket_off + w * size_of::<RtCacheSlotV4>())
                            .cast::<RtCacheSlotV4>(),
                    )
                };
                if sl.slot_gen == if is_pin { wan_gen } else { lan_gen } {
                    count += 1;
                }
            }
        }
    }
    count
}

// ── Standalone Skeleton `MapMut<'_>` Test Helpers (libbpf-owned Arena mmap) ──

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
fn with_skel_cache_ptrs<R>(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    f: impl FnOnce(*mut RtCacheCtrlState, *mut u8) -> R,
) -> R {
    let mut globals_sz = 0u64;
    let arena_ptr = unsafe {
        libbpf_sys::bpf_map__initial_value(arena_map.as_libbpf_object().as_ptr(), &mut globals_sz)
    }
    .cast::<u8>();
    assert!(
        !arena_ptr.is_null(),
        "standalone skeleton rt_cache_arena must own its libbpf mmap (for shared caches, inspect RouteCache directly)"
    );

    let ctrl_raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size_of::<RtCacheCtrlState>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            ctrl_map.as_fd().as_raw_fd(),
            0,
        )
    };
    assert_ne!(ctrl_raw, libc::MAP_FAILED, "mmap standalone rt_cache_ctrl_map failed");
    let out = f(ctrl_raw.cast::<RtCacheCtrlState>(), arena_ptr);
    unsafe {
        libc::munmap(ctrl_raw, size_of::<RtCacheCtrlState>());
    }
    out
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
pub(crate) fn ensure_skel_cache_ready(ctrl_map: &MapMut<'_>, arena_map: &MapMut<'_>) {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        if (*ctrl_ptr).cfg.lan_ttl == 0 {
            init_raw_cache_state(ctrl_ptr, arena_ptr);
        }
    });
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
pub(crate) fn lookup_skel_cache_v4(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    filter_cache_type: Option<u32>,
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> Option<Route4CacheValue> {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        lookup_raw_v4(ctrl_ptr, arena_ptr, filter_cache_type, local, remote)
    })
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
pub(crate) fn lookup_skel_cache_v6(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    filter_cache_type: Option<u32>,
    local: Ipv6Addr,
    remote: Ipv6Addr,
) -> Option<Route6CacheValue> {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        lookup_raw_v6(ctrl_ptr, arena_ptr, filter_cache_type, local, remote)
    })
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn lookup_skel_cache_v4_l2(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    filter_cache_type: Option<u32>,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route4CacheValue> {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        lookup_raw_v4_l2(
            ctrl_ptr,
            arena_ptr,
            filter_cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
        )
    })
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn lookup_skel_cache_v6_l2(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    filter_cache_type: Option<u32>,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
) -> Option<Route6CacheValue> {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        lookup_raw_v6_l2(
            ctrl_ptr,
            arena_ptr,
            filter_cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
        )
    })
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
pub(crate) fn put_skel_cache_v4(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    cache_type: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    val: Route4CacheValue,
) {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        if (*ctrl_ptr).cfg.lan_ttl == 0 {
            init_raw_cache_state(ctrl_ptr, arena_ptr);
        }
        put_raw_v4(ctrl_ptr, arena_ptr, cache_type, local, remote, val);
    });
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
pub(crate) fn put_skel_cache_v6(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    cache_type: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    val: Route6CacheValue,
) {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        if (*ctrl_ptr).cfg.lan_ttl == 0 {
            init_raw_cache_state(ctrl_ptr, arena_ptr);
        }
        put_raw_v6(ctrl_ptr, arena_ptr, cache_type, local, remote, val);
    });
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_skel_cache_v4_l2(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    cache_type: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    val: Route4CacheValue,
) {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        if (*ctrl_ptr).cfg.lan_ttl == 0 {
            init_raw_cache_state(ctrl_ptr, arena_ptr);
        }
        put_raw_v4_l2(
            ctrl_ptr,
            arena_ptr,
            cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
            val,
        );
    });
}

#[cfg(test)]
#[cfg_attr(not(feature = "bpf-test"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_skel_cache_v6_l2(
    ctrl_map: &MapMut<'_>,
    arena_map: &MapMut<'_>,
    cache_type: u32,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    val: Route6CacheValue,
) {
    with_skel_cache_ptrs(ctrl_map, arena_map, |ctrl_ptr, arena_ptr| unsafe {
        if (*ctrl_ptr).cfg.lan_ttl == 0 {
            init_raw_cache_state(ctrl_ptr, arena_ptr);
        }
        put_raw_v6_l2(
            ctrl_ptr,
            arena_ptr,
            cache_type,
            local,
            remote,
            local_port,
            remote_port,
            proto,
            val,
        );
    });
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use landscape_common::domain::flow::trace::FlowVerdictRequest;

    use super::*;
    use crate::LandscapeMapPath;
    use crate::maps::route::trace::trace_flow_verdict;
    use crate::test_support::isolated_pin_root;

    #[test]
    fn generation_invalidation_isolates_lan_and_wan_and_updates_trace_verdict() {
        let root = isolated_pin_root("rt-cache-gen-inval");
        let paths = LandscapeMapPath::from_root(&root);
        let cache = RouteCache::new().unwrap();
        let cfg = unsafe { (*cache.ctrl_ptr).cfg };
        assert_eq!(cfg.lan_ttl, DEFAULT_LAN_TTL_TICKS);
        assert_eq!(cfg.wan_ttl, DEFAULT_WAN_TTL_TICKS);
        assert_eq!(cfg.refresh_ticks, DEFAULT_REFRESH_TICKS);

        let src4 = Ipv4Addr::new(192, 168, 1, 10);
        let dst4_lan = Ipv4Addr::new(203, 0, 113, 10);
        let dst4_wan = Ipv4Addr::new(203, 0, 113, 20);
        let src6 = Ipv6Addr::from_str("fd00::10").unwrap();
        let dst6_lan = Ipv6Addr::from_str("2001:db8::10").unwrap();
        let dst6_wan = Ipv6Addr::from_str("2001:db8::20").unwrap();

        cache.put_v4(
            LAN_CACHE,
            src4,
            dst4_lan,
            Route4CacheValue { ifindex: 11, mark_value: 5, ..Default::default() },
        );
        cache.put_v4_l2(
            LAN_CACHE,
            src4,
            dst4_lan,
            30001,
            443,
            6,
            Route4CacheValue { ifindex: 11, mark_value: 5, ..Default::default() },
        );
        cache.put_v4_l2(
            WAN_CACHE,
            src4,
            dst4_wan,
            8080,
            60000,
            6,
            Route4CacheValue {
                ifindex: 12,
                link_chain_id: 7,
                ..Default::default()
            },
        );
        cache.put_v6(
            LAN_CACHE,
            src6,
            dst6_lan,
            Route6CacheValue {
                ifindex: 11,
                mark_value: 0x0309,
                ..Default::default()
            },
        );
        cache.put_v6_l2(
            WAN_CACHE,
            src6,
            dst6_wan,
            8080,
            60000,
            6,
            Route6CacheValue {
                ifindex: 12,
                link_chain_id: 8,
                ..Default::default()
            },
        );

        // `trace_flow_verdict` sees live LAN cache entries (flow 5 -> consistent on v4,
        // mismatched mark 0x0309 on v6) and ignores L2 WAN_PIN entries.
        let trace_before = trace_flow_verdict(
            &paths,
            &cache,
            FlowVerdictRequest {
                flow_id: 5,
                src_ipv4: Some(src4),
                src_ipv6: Some(src6),
                dst_ips: vec![IpAddr::V4(dst4_lan), IpAddr::V4(dst4_wan), IpAddr::V6(dst6_lan)],
                l4_proto: None,
                src_port: None,
                dst_port: None,
            },
        );
        assert_eq!(trace_before.verdicts.len(), 3);
        assert!(trace_before.verdicts[0].has_cache);
        assert_eq!(trace_before.verdicts[0].cached_mark, Some(5));
        assert!(trace_before.verdicts[0].cache_consistent);
        assert!(!trace_before.verdicts[1].has_cache, "WAN_PIN entry is not LAN verdict cache");
        assert!(trace_before.verdicts[2].has_cache);
        assert_eq!(trace_before.verdicts[2].cached_mark, Some(0x0309));
        assert!(!trace_before.verdicts[2].cache_consistent);

        // 1. O(1) LAN invalidation drops both L1 & L2 LAN entries while preserving L2 WAN_PIN.
        cache.invalidate_lan();
        assert!(cache.lookup_v4(Some(LAN_CACHE), src4, dst4_lan).is_none());
        assert!(cache.lookup_v4_l2(Some(LAN_CACHE), src4, dst4_lan, 30001, 443, 6).is_none());
        assert!(cache.lookup_v6(Some(LAN_CACHE), src6, dst6_lan).is_none());
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), src4, dst4_wan, 8080, 60000, 6).unwrap().ifindex,
            12
        );
        assert_eq!(
            cache.lookup_v6_l2(Some(WAN_CACHE), src6, dst6_wan, 8080, 60000, 6).unwrap().ifindex,
            12
        );

        let trace_after = trace_flow_verdict(
            &paths,
            &cache,
            FlowVerdictRequest {
                flow_id: 5,
                src_ipv4: Some(src4),
                src_ipv6: Some(src6),
                dst_ips: vec![IpAddr::V4(dst4_lan), IpAddr::V6(dst6_lan)],
                l4_proto: None,
                src_port: None,
                dst_port: None,
            },
        );
        assert!(!trace_after.verdicts[0].has_cache);
        assert!(!trace_after.verdicts[1].has_cache);

        // 2. Re-seed LAN, then O(1) WAN invalidation drops L2 WAN_PIN while preserving LAN.
        cache.put_v4(
            LAN_CACHE,
            src4,
            dst4_lan,
            Route4CacheValue { ifindex: 21, mark_value: 5, ..Default::default() },
        );
        cache.invalidate_wan();
        assert_eq!(cache.lookup_v4(Some(LAN_CACHE), src4, dst4_lan).unwrap().ifindex, 21);
        assert!(cache.lookup_v4_l2(Some(WAN_CACHE), src4, dst4_wan, 8080, 60000, 6).is_none());
        assert!(cache.lookup_v6_l2(Some(WAN_CACHE), src6, dst6_wan, 8080, 60000, 6).is_none());
    }

    /// Pure userspace, page-aligned backing store for `RtCacheCtrlState` +
    /// `rt_cache_arena` so selective invalidation tests run without root/BPF.
    struct MemoryRouteCache {
        ctrl_ptr: *mut RtCacheCtrlState,
        ctrl_layout: std::alloc::Layout,
        arena_ptr: *mut u8,
        arena_layout: std::alloc::Layout,
    }

    impl MemoryRouteCache {
        fn new() -> Self {
            let ctrl_layout =
                std::alloc::Layout::from_size_align(size_of::<RtCacheCtrlState>(), 4096).unwrap();
            let arena_layout =
                std::alloc::Layout::from_size_align(RT_CACHE_ARENA_BYTES, 4096).unwrap();
            let ctrl_ptr =
                unsafe { std::alloc::alloc_zeroed(ctrl_layout).cast::<RtCacheCtrlState>() };
            assert!(!ctrl_ptr.is_null(), "alloc ctrl failed");
            let arena_ptr = unsafe { std::alloc::alloc_zeroed(arena_layout) };
            assert!(!arena_ptr.is_null(), "alloc arena failed");
            unsafe {
                let cfg = &raw mut (*ctrl_ptr).cfg;
                (*cfg).lan_gen = 0;
                (*cfg).wan_gen = 0;
                (*cfg).lan_ttl = DEFAULT_LAN_TTL_TICKS;
                (*cfg).wan_ttl = DEFAULT_WAN_TTL_TICKS;
                (*cfg).refresh_ticks = DEFAULT_REFRESH_TICKS;
            }
            Self { ctrl_ptr, ctrl_layout, arena_ptr, arena_layout }
        }

        fn put_v4(&self, local: Ipv4Addr, remote: Ipv4Addr, val: Route4CacheValue) {
            unsafe { put_raw_v4(self.ctrl_ptr, self.arena_ptr, LAN_CACHE, local, remote, val) };
        }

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
        ) {
            unsafe {
                put_raw_v4_l2(
                    self.ctrl_ptr,
                    self.arena_ptr,
                    cache_type,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                    val,
                );
            }
        }

        fn put_v6(&self, local: Ipv6Addr, remote: Ipv6Addr, val: Route6CacheValue) {
            unsafe { put_raw_v6(self.ctrl_ptr, self.arena_ptr, LAN_CACHE, local, remote, val) };
        }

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
        ) {
            unsafe {
                put_raw_v6_l2(
                    self.ctrl_ptr,
                    self.arena_ptr,
                    cache_type,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                    val,
                );
            }
        }

        fn lookup_v4(
            &self,
            filter: Option<u32>,
            local: Ipv4Addr,
            remote: Ipv4Addr,
        ) -> Option<Route4CacheValue> {
            unsafe { lookup_raw_v4(self.ctrl_ptr, self.arena_ptr, filter, local, remote) }
        }

        #[allow(clippy::too_many_arguments)]
        fn lookup_v4_l2(
            &self,
            filter: Option<u32>,
            local: Ipv4Addr,
            remote: Ipv4Addr,
            local_port: u16,
            remote_port: u16,
            proto: u8,
        ) -> Option<Route4CacheValue> {
            unsafe {
                lookup_raw_v4_l2(
                    self.ctrl_ptr,
                    self.arena_ptr,
                    filter,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                )
            }
        }

        fn lookup_v6(
            &self,
            filter: Option<u32>,
            local: Ipv6Addr,
            remote: Ipv6Addr,
        ) -> Option<Route6CacheValue> {
            unsafe { lookup_raw_v6(self.ctrl_ptr, self.arena_ptr, filter, local, remote) }
        }

        #[allow(clippy::too_many_arguments)]
        fn lookup_v6_l2(
            &self,
            filter: Option<u32>,
            local: Ipv6Addr,
            remote: Ipv6Addr,
            local_port: u16,
            remote_port: u16,
            proto: u8,
        ) -> Option<Route6CacheValue> {
            unsafe {
                lookup_raw_v6_l2(
                    self.ctrl_ptr,
                    self.arena_ptr,
                    filter,
                    local,
                    remote,
                    local_port,
                    remote_port,
                    proto,
                )
            }
        }

        fn invalidate_for_remote_ips(&self, ips: &[IpAddr]) -> usize {
            unsafe { invalidate_raw_lan_for_remote_ips(self.ctrl_ptr, self.arena_ptr, ips) }
        }

        fn invalidate_lan(&self) {
            unsafe { bump_gen_ptr(&raw mut (*self.ctrl_ptr).cfg.lan_gen) };
        }

        fn bucket_seq(&self, tbl: usize, b: usize) -> u64 {
            let flat = tbl * RT_CACHE_BUCKETS + b;
            unsafe {
                AtomicU64::from_ptr(&raw mut (*self.ctrl_ptr).buckets[flat].seq)
                    .load(Ordering::Acquire)
            }
        }
    }

    impl Drop for MemoryRouteCache {
        fn drop(&mut self) {
            unsafe {
                std::alloc::dealloc(self.ctrl_ptr.cast::<u8>(), self.ctrl_layout);
                std::alloc::dealloc(self.arena_ptr, self.arena_layout);
            }
        }
    }

    fn v4_l1_bucket(local: Ipv4Addr, remote: Ipv4Addr) -> usize {
        let (_, _, pair) = pack_v4_pair(local, remote);
        (mix64(pair) as usize) & (RT_CACHE_BUCKETS - 1)
    }

    fn v4_l2_bucket(
        local: Ipv4Addr,
        remote: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        proto: u8,
    ) -> usize {
        let (_, _, pair) = pack_v4_pair(local, remote);
        let ports = (local_port.to_be() as u32) | ((remote_port.to_be() as u32) << 16);
        let h1 = mix64(pair);
        let h2 = mix64(h1 ^ (((ports as u64) << 16) | (proto as u64)) ^ 0x9e37_79b9_7f4a_7c15);
        (h2 as usize) & (RT_CACHE_BUCKETS - 1)
    }

    #[test]
    fn selective_invalidation_clears_matching_v4_l1_and_l2_while_preserving_unrelated_and_wan_pin()
    {
        let cache = MemoryRouteCache::new();
        let lan_a = Ipv4Addr::new(192, 168, 1, 10);
        let lan_b = Ipv4Addr::new(192, 168, 1, 20);
        let target_remote = Ipv4Addr::new(198, 18, 1, 2);
        let other_remote = Ipv4Addr::new(198, 18, 1, 9);

        // Target remote has L1 entries for two LAN clients plus two L2 5-tuple entries.
        cache.put_v4(
            lan_a,
            target_remote,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v4(
            lan_b,
            target_remote,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v4_l2(
            LAN_CACHE,
            lan_a,
            target_remote,
            40001,
            443,
            6,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v4_l2(
            LAN_CACHE,
            lan_b,
            target_remote,
            40002,
            443,
            17,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );

        // Same target_remote also has an inbound WAN_PIN L2 entry (must NEVER be touched).
        cache.put_v4_l2(
            WAN_CACHE,
            lan_a,
            target_remote,
            8080,
            55000,
            6,
            Route4CacheValue {
                ifindex: 12,
                link_chain_id: 7,
                ..Default::default()
            },
        );

        // Unrelated remote has both L1 and L2 (multi-WAN FiveTuple) entries (must survive).
        cache.put_v4(
            lan_a,
            other_remote,
            Route4CacheValue { ifindex: 21, mark_value: 5, ..Default::default() },
        );
        cache.put_v4_l2(
            LAN_CACHE,
            lan_a,
            other_remote,
            41001,
            443,
            6,
            Route4CacheValue { ifindex: 21, mark_value: 5, ..Default::default() },
        );
        cache.put_v4_l2(
            LAN_CACHE,
            lan_a,
            other_remote,
            41002,
            443,
            6,
            Route4CacheValue { ifindex: 22, mark_value: 5, ..Default::default() },
        );

        let b1_a = v4_l1_bucket(lan_a, target_remote);
        let l2_cnt_before = unsafe { (*cache.ctrl_ptr).l2_cnt_v4[b1_a] };
        assert_eq!(l2_cnt_before, 2, "lan_a + target_remote has 1 LAN L2 + 1 WAN_PIN L2");

        let removed = cache.invalidate_for_remote_ips(&[IpAddr::V4(target_remote)]);
        assert_eq!(removed, 4, "must invalidate both L1 and both L2 LAN entries for target_remote");

        // All LAN L1 & L2 entries for target_remote now miss.
        assert!(cache.lookup_v4(Some(LAN_CACHE), lan_a, target_remote).is_none());
        assert!(cache.lookup_v4(Some(LAN_CACHE), lan_b, target_remote).is_none());
        assert!(cache.lookup_v4_l2(Some(LAN_CACHE), lan_a, target_remote, 40001, 443, 6).is_none());
        assert!(
            cache.lookup_v4_l2(Some(LAN_CACHE), lan_b, target_remote, 40002, 443, 17).is_none()
        );

        // `scan_raw_v4_l2_by_pair` only reports the surviving WAN_PIN entry.
        let (total_l2, recs) = unsafe {
            scan_raw_v4_l2_by_pair(cache.ctrl_ptr, cache.arena_ptr, lan_a, target_remote, 16)
        };
        assert_eq!(total_l2, 1);
        assert_eq!(recs.len(), 1);
        assert!(recs[0].is_pinned);
        assert_eq!(recs[0].ifindex, 12);

        // Same-remote WAN_PIN is 100% preserved.
        let pin = cache
            .lookup_v4_l2(Some(WAN_CACHE), lan_a, target_remote, 8080, 55000, 6)
            .expect("WAN_PIN on same remote_ip must survive selective LAN invalidation");
        assert_eq!(pin.ifindex, 12);
        assert_eq!(pin.link_chain_id, 7);
        assert_eq!(pin.is_pinned, 1);

        // Unrelated remote L1 and FiveTuple L2 entries are 100% preserved.
        assert_eq!(cache.lookup_v4(Some(LAN_CACHE), lan_a, other_remote).unwrap().ifindex, 21);
        assert_eq!(
            cache
                .lookup_v4_l2(Some(LAN_CACHE), lan_a, other_remote, 41001, 443, 6)
                .unwrap()
                .ifindex,
            21
        );
        assert_eq!(
            cache
                .lookup_v4_l2(Some(LAN_CACHE), lan_a, other_remote, 41002, 443, 6)
                .unwrap()
                .ifindex,
            22
        );

        // `l2_cnt_v4` stays conserved (tags untouched so BPF eviction decrements accurately).
        assert_eq!(unsafe { (*cache.ctrl_ptr).l2_cnt_v4[b1_a] }, l2_cnt_before);

        // Second invalidation of the same already-zeroed IP is a lock-free no-op.
        let seq_before = cache.bucket_seq(RT_CACHE_TBL_V4_L1, b1_a);
        assert_eq!(cache.invalidate_for_remote_ips(&[IpAddr::V4(target_remote)]), 0);
        assert_eq!(
            cache.bucket_seq(RT_CACHE_TBL_V4_L1, b1_a),
            seq_before,
            "already-invalidated slot must not acquire bucket seqlock on repeat scan"
        );
    }

    #[test]
    fn selective_invalidation_clears_matching_v6_l1_and_l2_while_preserving_unrelated_and_wan_pin()
    {
        let cache = MemoryRouteCache::new();
        let lan_a = Ipv6Addr::from_str("fd00::10").unwrap();
        let lan_b = Ipv6Addr::from_str("fd00::20").unwrap();
        let target_remote = Ipv6Addr::from_str("2001:db8:feed::2").unwrap();
        let other_remote = Ipv6Addr::from_str("2001:db8:feed::9").unwrap();

        cache.put_v6(
            lan_a,
            target_remote,
            Route6CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v6(
            lan_b,
            target_remote,
            Route6CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v6_l2(
            LAN_CACHE,
            lan_a,
            target_remote,
            42001,
            443,
            6,
            Route6CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v6_l2(
            WAN_CACHE,
            lan_a,
            target_remote,
            8080,
            56000,
            6,
            Route6CacheValue {
                ifindex: 12,
                link_chain_id: 9,
                ..Default::default()
            },
        );
        cache.put_v6(
            lan_a,
            other_remote,
            Route6CacheValue { ifindex: 21, mark_value: 5, ..Default::default() },
        );
        cache.put_v6_l2(
            LAN_CACHE,
            lan_a,
            other_remote,
            43001,
            443,
            17,
            Route6CacheValue { ifindex: 22, mark_value: 5, ..Default::default() },
        );

        let removed = cache.invalidate_for_remote_ips(&[IpAddr::V6(target_remote)]);
        assert_eq!(removed, 3);

        assert!(cache.lookup_v6(Some(LAN_CACHE), lan_a, target_remote).is_none());
        assert!(cache.lookup_v6(Some(LAN_CACHE), lan_b, target_remote).is_none());
        assert!(cache.lookup_v6_l2(Some(LAN_CACHE), lan_a, target_remote, 42001, 443, 6).is_none());

        let pin = cache
            .lookup_v6_l2(Some(WAN_CACHE), lan_a, target_remote, 8080, 56000, 6)
            .expect("v6 WAN_PIN on same remote_ip must survive");
        assert_eq!(pin.ifindex, 12);
        assert_eq!(pin.link_chain_id, 9);

        assert_eq!(cache.lookup_v6(Some(LAN_CACHE), lan_a, other_remote).unwrap().ifindex, 21);
        assert_eq!(
            cache
                .lookup_v6_l2(Some(LAN_CACHE), lan_a, other_remote, 43001, 443, 17)
                .unwrap()
                .ifindex,
            22
        );

        assert_eq!(cache.invalidate_for_remote_ips(&[IpAddr::V6(target_remote)]), 0);
    }

    #[test]
    fn selective_invalidation_isolates_families_and_handles_large_dedup_batches() {
        let cache = MemoryRouteCache::new();
        let src4 = Ipv4Addr::new(192, 168, 1, 10);
        let src6 = Ipv6Addr::from_str("fd00::10").unwrap();
        let keep4 = Ipv4Addr::new(198, 51, 100, 200);
        let keep6 = Ipv6Addr::from_str("2001:db8:beef::200").unwrap();

        cache.put_v4(
            src4,
            keep4,
            Route4CacheValue { ifindex: 30, mark_value: 7, ..Default::default() },
        );
        cache.put_v6(
            src6,
            keep6,
            Route6CacheValue { ifindex: 31, mark_value: 7, ..Default::default() },
        );

        // Empty list is a no-op.
        assert_eq!(cache.invalidate_for_remote_ips(&[]), 0);

        // > 16 unique targets triggers the `binary_search` branch (with duplicates mixed in).
        let mut batch_v4 = Vec::new();
        for i in 1..=24u8 {
            let dst = Ipv4Addr::new(198, 18, 10, i);
            cache.put_v4(
                src4,
                dst,
                Route4CacheValue { ifindex: 11, mark_value: 1, ..Default::default() },
            );
            batch_v4.push(IpAddr::V4(dst));
            batch_v4.push(IpAddr::V4(dst)); // duplicate
        }

        // Invalidating IPv4 batch must NOT touch IPv6 or `keep4`.
        assert_eq!(cache.invalidate_for_remote_ips(&batch_v4), 24);
        for i in 1..=24u8 {
            assert!(
                cache.lookup_v4(Some(LAN_CACHE), src4, Ipv4Addr::new(198, 18, 10, i)).is_none()
            );
        }
        assert_eq!(cache.lookup_v4(Some(LAN_CACHE), src4, keep4).unwrap().ifindex, 30);
        assert_eq!(cache.lookup_v6(Some(LAN_CACHE), src6, keep6).unwrap().ifindex, 31);

        // Large IPv6 batch must NOT touch surviving IPv4 `keep4` or `keep6`.
        let mut batch_v6 = Vec::new();
        for i in 1..=20u16 {
            let dst = Ipv6Addr::new(0x2001, 0xdb8, 0x10, 0, 0, 0, 0, i);
            cache.put_v6_l2(
                LAN_CACHE,
                src6,
                dst,
                50000 + i,
                443,
                6,
                Route6CacheValue { ifindex: 11, mark_value: 1, ..Default::default() },
            );
            batch_v6.push(IpAddr::V6(dst));
        }
        assert_eq!(cache.invalidate_for_remote_ips(&batch_v6), 20);
        for i in 1..=20u16 {
            let dst = Ipv6Addr::new(0x2001, 0xdb8, 0x10, 0, 0, 0, 0, i);
            assert!(cache.lookup_v6_l2(Some(LAN_CACHE), src6, dst, 50000 + i, 443, 6).is_none());
        }
        assert_eq!(cache.lookup_v4(Some(LAN_CACHE), src4, keep4).unwrap().ifindex, 30);
        assert_eq!(cache.lookup_v6(Some(LAN_CACHE), src6, keep6).unwrap().ifindex, 31);
    }

    #[test]
    fn selective_invalidation_preserves_seq_hand_and_pbits_and_skips_stale_gen_slots() {
        let cache = MemoryRouteCache::new();
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(198, 18, 2, 2);

        cache.put_v4_l2(
            LAN_CACHE,
            src,
            target,
            30001,
            443,
            6,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        let b2 = v4_l2_bucket(src, target, 30001, 443, 6);
        let flat = RT_CACHE_TBL_V4_L2 * RT_CACHE_BUCKETS + b2;

        // Stamp a non-zero clock hand (5) and non-zero pbits (bit 3 = WAN_PIN on another way).
        let seq_atom = unsafe { AtomicU64::from_ptr(&raw mut (*cache.ctrl_ptr).buckets[flat].seq) };
        let seeded_seq = (10u64) | (5u64 << 53) | ((1u64 << 3) << 56);
        seq_atom.store(seeded_seq, Ordering::Release);

        assert_eq!(cache.invalidate_for_remote_ips(&[IpAddr::V4(target)]), 1);

        let after_seq = seq_atom.load(Ordering::Acquire);
        assert_eq!(after_seq & 1, 0, "bucket seqlock must be unlocked");
        assert_eq!(after_seq & RT_SEQ_VER_MASK, 12, "seqlock version must advance by +2");
        assert_eq!((after_seq >> 53) & 7, 5, "clock hand bits must be preserved");
        assert_eq!((after_seq >> 56) as u8, 1u8 << 3, "WAN_PIN pbits must be preserved");

        // Re-seed, globally bump `lan_gen` (turning the slot into a stale zombie), and confirm
        // selective invalidation skips it without touching `seq`.
        cache.put_v4_l2(
            LAN_CACHE,
            src,
            target,
            30001,
            443,
            6,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.invalidate_lan();
        let seq_before = seq_atom.load(Ordering::Acquire);
        assert_eq!(cache.invalidate_for_remote_ips(&[IpAddr::V4(target)]), 0);
        assert_eq!(seq_atom.load(Ordering::Acquire), seq_before);
    }

    #[test]
    fn selective_invalidation_falls_back_to_lan_gen_on_persistent_seqlock_contention() {
        let cache = MemoryRouteCache::new();
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(198, 18, 3, 3);
        let other = Ipv4Addr::new(198, 18, 3, 9);

        cache.put_v4(
            src,
            target,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v4(
            src,
            other,
            Route4CacheValue { ifindex: 12, mark_value: 5, ..Default::default() },
        );
        cache.put_v4_l2(
            WAN_CACHE,
            src,
            target,
            8080,
            60000,
            6,
            Route4CacheValue {
                ifindex: 13,
                link_chain_id: 4,
                ..Default::default()
            },
        );

        // Hold writer bit (odd seq) on target's L1 bucket to simulate extreme contention.
        let b1 = v4_l1_bucket(src, target);
        let flat = RT_CACHE_TBL_V4_L1 * RT_CACHE_BUCKETS + b1;
        let seq_atom = unsafe { AtomicU64::from_ptr(&raw mut (*cache.ctrl_ptr).buckets[flat].seq) };
        let orig_seq = seq_atom.load(Ordering::Acquire);
        seq_atom.store(orig_seq | 1, Ordering::Release);

        let lan_gen_before = unsafe { (*cache.ctrl_ptr).cfg.lan_gen };
        let _ = cache.invalidate_for_remote_ips(&[IpAddr::V4(target)]);
        let lan_gen_after = unsafe { (*cache.ctrl_ptr).cfg.lan_gen };

        // Release simulated lock before checking lookups.
        seq_atom.store(orig_seq, Ordering::Release);

        assert_eq!(
            lan_gen_after,
            lan_gen_before + 1,
            "contended bucket must safely fall back to O(1) lan_gen invalidation"
        );
        assert!(cache.lookup_v4(Some(LAN_CACHE), src, target).is_none());
        assert!(cache.lookup_v4(Some(LAN_CACHE), src, other).is_none());
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), src, target, 8080, 60000, 6).unwrap().ifindex,
            13,
            "fallback invalidation must still preserve WAN_PIN"
        );
    }

    #[test]
    fn selective_invalidation_preserves_wan_pin_sharing_same_l2_bucket_and_remote_ip() {
        let cache = MemoryRouteCache::new();
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(198, 18, 4, 4);

        // Find two distinct 5-tuples for the exact same (src, target) that collide in the same L2 bucket.
        let lan_sport = 40000u16;
        let lan_dport = 443u16;
        let target_b2 = v4_l2_bucket(src, target, lan_sport, lan_dport, 6);
        let wan_dport = (1024u16..=65535u16)
            .find(|&p| p != lan_dport && v4_l2_bucket(src, target, 8080, p, 6) == target_b2)
            .expect("must find colliding L2 bucket port");

        cache.put_v4_l2(
            LAN_CACHE,
            src,
            target,
            lan_sport,
            lan_dport,
            6,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.put_v4_l2(
            WAN_CACHE,
            src,
            target,
            8080,
            wan_dport,
            6,
            Route4CacheValue {
                ifindex: 12,
                link_chain_id: 9,
                ..Default::default()
            },
        );

        let removed = cache.invalidate_for_remote_ips(&[IpAddr::V4(target)]);
        assert_eq!(removed, 1, "only the LAN way in the shared L2 bucket should be invalidated");
        assert!(
            cache.lookup_v4_l2(Some(LAN_CACHE), src, target, lan_sport, lan_dport, 6).is_none()
        );
        let pin = cache
            .lookup_v4_l2(Some(WAN_CACHE), src, target, 8080, wan_dport, 6)
            .expect("co-located WAN_PIN way in the same L2 bucket must survive");
        assert_eq!(pin.ifindex, 12);
        assert_eq!(pin.link_chain_id, 9);
    }

    #[test]
    fn selective_invalidation_concurrent_with_bpf_seqlock_writer_never_corrupts_wan_pin() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        // Wrapper to share the pure userspace memory cache across threads in this test.
        struct SharedMem(MemoryRouteCache);
        unsafe impl Send for SharedMem {}
        unsafe impl Sync for SharedMem {}

        let cache = Arc::new(SharedMem(MemoryRouteCache::new()));
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(198, 18, 5, 5);
        let other = Ipv4Addr::new(198, 18, 5, 9);

        let lan_sport = 45000u16;
        let lan_dport = 443u16;
        let target_b2 = v4_l2_bucket(src, target, lan_sport, lan_dport, 6);
        let wan_dport = (1024u16..=65535u16)
            .find(|&p| p != lan_dport && v4_l2_bucket(src, target, 8080, p, 6) == target_b2)
            .expect("must find colliding L2 bucket port");

        cache.0.put_v4_l2(
            LAN_CACHE,
            src,
            target,
            lan_sport,
            lan_dport,
            6,
            Route4CacheValue { ifindex: 11, mark_value: 0, ..Default::default() },
        );
        cache.0.put_v4_l2(
            WAN_CACHE,
            src,
            target,
            8080,
            wan_dport,
            6,
            Route4CacheValue {
                ifindex: 12,
                link_chain_id: 7,
                ..Default::default()
            },
        );
        cache.0.put_v4(
            src,
            other,
            Route4CacheValue { ifindex: 21, mark_value: 5, ..Default::default() },
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stop_w = stop.clone();
        let cache_w = cache.clone();

        // Writer thread mimics BPF `rt4_write_entry`: non-blocking seqlock trylock
        // that re-stamps the target LAN slot's `slot_gen = lan_gen` inside the bucket.
        let writer = std::thread::spawn(move || {
            let flat = RT_CACHE_TBL_V4_L2 * RT_CACHE_BUCKETS + target_b2;
            let bucket_off =
                RT_CACHE_OFF_V4_L2 + target_b2 * RT_CACHE_WAYS * size_of::<RtCacheSlotV4>();
            let target_be = target.to_bits().to_be();
            while !stop_w.load(Ordering::Relaxed) {
                unsafe {
                    let bctrl = &raw mut (*cache_w.0.ctrl_ptr).buckets[flat];
                    let seq_atom = AtomicU64::from_ptr(&raw mut (*bctrl).seq);
                    let s = seq_atom.load(Ordering::Acquire);
                    if (s & 1) != 0 {
                        std::hint::spin_loop();
                        continue;
                    }
                    if seq_atom
                        .compare_exchange(s, s | 1, Ordering::Acquire, Ordering::Relaxed)
                        .is_err()
                    {
                        continue;
                    }
                    let lan_gen = active_gen(
                        AtomicU32::from_ptr(&raw mut (*cache_w.0.ctrl_ptr).cfg.lan_gen)
                            .load(Ordering::Acquire),
                    );
                    let pbits = (s >> 56) as u8;
                    let tags = AtomicU64::from_ptr(&raw mut (*bctrl).tags).load(Ordering::Relaxed);
                    for w in 0..RT_CACHE_WAYS {
                        if ((tags >> (w * 8)) & 0x80) == 0 || (pbits & (1u8 << w)) != 0 {
                            continue;
                        }
                        let slot_ptr = cache_w
                            .0
                            .arena_ptr
                            .add(bucket_off + w * size_of::<RtCacheSlotV4>())
                            .cast::<RtCacheSlotV4>();
                        if std::ptr::read_volatile(&raw const (*slot_ptr).remote_addr) == target_be
                        {
                            AtomicU32::from_ptr(&raw mut (*slot_ptr).slot_gen)
                                .store(lan_gen, Ordering::Release);
                        }
                    }
                    let hand = (s >> 53) & 7;
                    let ver = s.wrapping_add(2) & RT_SEQ_VER_MASK;
                    let next_s = ver | (hand << 53) | ((pbits as u64) << 56);
                    let _ = seq_atom.compare_exchange(
                        s | 1,
                        next_s,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    );
                }
            }
        });

        for _ in 0..100 {
            let _ = cache.0.invalidate_for_remote_ips(&[IpAddr::V4(target)]);
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();

        // Final invalidation after writer stops guarantees the target LAN slot misses,
        // while the co-located WAN_PIN and unrelated LAN entry remain 100% intact.
        let _ = cache.0.invalidate_for_remote_ips(&[IpAddr::V4(target)]);
        assert!(
            cache.0.lookup_v4_l2(Some(LAN_CACHE), src, target, lan_sport, lan_dport, 6).is_none()
        );
        assert_eq!(
            cache
                .0
                .lookup_v4_l2(Some(WAN_CACHE), src, target, 8080, wan_dport, 6)
                .expect("WAN_PIN must survive concurrent seqlock invalidation")
                .ifindex,
            12
        );
        assert_eq!(
            cache
                .0
                .lookup_v4(Some(LAN_CACHE), src, other)
                .expect("unrelated LAN must survive")
                .ifindex,
            21
        );
    }
}
