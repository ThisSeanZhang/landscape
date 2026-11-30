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
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd};
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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
            bump_gen_ptr(&raw const (*self.ctrl_ptr).cfg.lan_gen);
        }
    }

    /// O(1) WAN return-path cache invalidation (`wan_gen += 1` in shared
    /// memory, zero syscalls, 100% preserving LAN entries).
    pub fn invalidate_wan(&self) {
        unsafe {
            bump_gen_ptr(&raw const (*self.ctrl_ptr).cfg.wan_gen);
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

unsafe fn bump_gen_ptr(gen_ptr: *const u32) {
    let atom = unsafe { &*gen_ptr.cast::<AtomicU32>() };
    let prev = atom.fetch_add(1, Ordering::AcqRel);
    // Active generation in BPF is `raw == u32::MAX ? 1 : raw + 1`; skip wrap collision.
    if prev.wrapping_add(1) == u32::MAX {
        atom.fetch_add(2, Ordering::AcqRel);
    }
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
            _pad_tail: [0; 2],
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
            _pad_tail: [0; 2],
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
            _pad_tail: [0; 2],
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
            _pad_tail: [0; 2],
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
}
