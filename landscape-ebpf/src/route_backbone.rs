//! Route backbone: the link-independent dispatch substrate shared by the
//! LAN/WAN route services and every WAN link chain.
//!
//! Everything here is process-lifetime and shared by **all** links:
//!
//! * the global [`WanTrieDispatcher`] (dest IP / PPPoE session → chain id,
//!   the sole dispatch authority) plus the intro seed skeleton that carries
//!   its arena and pins the shared root prog arrays;
//! * the shared from-WAN exit skeletons pinned into the shared from-WAN
//!   exit maps (the from-LAN exits are owned by each WAN link chain);
//! * creation of the pinned prog-array maps every chain registers into.
//!
//! The root arrays are the route↔chain contract surface: their *shell*
//! lives here (pinned at boot), their *content* is written by per-link
//! [`crate::chain::wan_link`] chains.  Per-iface XDP slot arbitration
//! lives in [`crate::xdp_attach::XdpAttach`].

use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use libbpf_rs::MapCore;
use libbpf_rs::MapFlags;
use libbpf_rs::MapHandle;
use libbpf_rs::MapType;
use libbpf_rs::OpenMapMut;
use libbpf_rs::Program;
use libbpf_rs::libbpf_sys;
use libbpf_rs::skel::OpenSkel;
use libbpf_rs::skel::SkelBuilder;

use crate::LandscapeMapPath;
use crate::bpf_ctx;
use crate::bpf_error::LandscapeEbpfError;
use crate::bpf_error::LdEbpfResult;
use crate::chain::wan_ctrl::{WanCtrlHub, clone_map_handle};
use crate::landscape::OwnedOpenObject;
use crate::landscape::pin_and_reuse_map;
use crate::maps::route::cache::RouteCache;
use crate::maps::wan_trie::arena::mapped_table;
use crate::maps::wan_trie::dispatcher::WanTrieDispatcher;

/// Shared with `crate::maps` (wan binding writes go through this
/// skeleton's pinned map types).
use crate::skel::tc_wan_ingress_route::TcWanIngressRouteSkelBuilder;
use crate::skel::xdp_wan_intro::XdpWanIntroSkelBuilder;
use crate::skel::xdp_wan_route::XdpWanRouteSkelBuilder;

// ── Pure Rust map creation (delete-if-exists then create + pin) ──

fn bpf_create_opts() -> libbpf_sys::bpf_map_create_opts {
    libbpf_sys::bpf_map_create_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        ..Default::default()
    }
}

fn create_pinned_prog_array(path: &Path, max_entries: u32) -> LdEbpfResult<()> {
    create_pinned_map(path, MapType::ProgArray, 4, 4, max_entries)
}

/// Create an unpinned PROG_ARRAY. WAN links use one per chain as the
/// from-LAN exit slot shared by that chain's roots and stages.
///
/// `name` must match the skeleton map it will be reused into: libbpf keeps
/// the skeleton's full map name only when the kernel name is its 15-byte
/// truncation, which is what lets a later `load()` re-match the field.
pub(crate) fn create_prog_array_map(name: &str, max_entries: u32) -> LdEbpfResult<MapHandle> {
    let opts = bpf_create_opts();
    MapHandle::create(MapType::ProgArray, Some(name), 4, 4, max_entries, &opts).map_err(|e| {
        LandscapeEbpfError::Context {
            context: "create prog array map".to_string(),
            source: e,
        }
    })
}

fn create_pinned_map(
    path: &Path,
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> LdEbpfResult<()> {
    let _ = std::fs::remove_file(path);
    let opts = bpf_create_opts();
    let name = path.file_name().and_then(|s| s.to_str());
    let mut map = MapHandle::create(map_type, name, key_size, value_size, max_entries, &opts)
        .map_err(|e| crate::bpf_error::LandscapeEbpfError::Context {
            context: format!("create map {}", path.display()),
            source: e,
        })?;
    map.pin(path.to_str().unwrap_or_default()).map_err(|e| {
        crate::bpf_error::LandscapeEbpfError::Context {
            context: format!("pin map {}", path.display()),
            source: e,
        }
    })?;
    Ok(())
}

pub(crate) fn pinned_map(path: &Path) -> LdEbpfResult<MapHandle> {
    MapHandle::from_pinned_path(path).map_err(|e| crate::bpf_error::LandscapeEbpfError::Context {
        context: format!("open pinned map {}", path.display()),
        source: e,
    })
}

fn clear_map_entries(map: &libbpf_rs::MapMut<'_>) {
    let keys: Vec<Vec<u8>> = map.keys().collect();
    for key in keys {
        let _ = map.delete(&key);
    }
}

const SHAPED_CHAIN_SLOTS: usize = 1024;
const SHAPED_CHAIN_WORDS: usize = SHAPED_CHAIN_SLOTS / 64;

const _: () =
    assert!((landscape_common::domain::wan::link::LINK_CHAIN_ID_MAX as usize) < SHAPED_CHAIN_SLOTS);

/// Mirror of `struct shaped_chains_state` in `xdp_lan_route.bpf.c`.
#[repr(C)]
struct ShapedChainsState {
    active_count: u32,
    fail_safe_all: u32,
    bits: [u64; SHAPED_CHAIN_WORDS],
}

const _: () = assert!(std::mem::size_of::<ShapedChainsState>() == 136);

/// Shared unpinned 136-byte mmap-able shaper bitmap across all LAN XDP
/// attachments in this runtime. Unshaped warm cache hits check `active_count`
/// directly in L1 without any per-chain lookup.
pub struct ShapedChains {
    _map: MapHandle,
    state_ptr: *mut ShapedChainsState,
    write_lock: Mutex<()>,
}

// SAFETY: `_map` owns the kernel FD and `state_ptr` points to a `MAP_SHARED`
// kernel page valid for `ShapedChains`'s lifetime; writers serialize through
// `write_lock` and publish updates with Release atomic stores matching BPF.
unsafe impl Send for ShapedChains {}
unsafe impl Sync for ShapedChains {}

impl Drop for ShapedChains {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(
                self.state_ptr.cast::<libc::c_void>(),
                std::mem::size_of::<ShapedChainsState>(),
            );
        }
    }
}

impl ShapedChains {
    pub fn new() -> LdEbpfResult<Self> {
        let mut opts = bpf_create_opts();
        opts.map_flags = libbpf_sys::BPF_F_MMAPABLE;
        let map = bpf_ctx!(
            MapHandle::create(
                MapType::Array,
                Some("shaped_chains"),
                4,
                std::mem::size_of::<ShapedChainsState>() as u32,
                1,
                &opts,
            ),
            "create shaped_chains"
        )?;
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                std::mem::size_of::<ShapedChainsState>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map.as_fd().as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(LandscapeEbpfError::Context {
                context: "mmap shaped_chains failed".to_string(),
                source: std::io::Error::last_os_error().into(),
            });
        }
        Ok(Self {
            _map: map,
            state_ptr: raw.cast::<ShapedChainsState>(),
            write_lock: Mutex::new(()),
        })
    }

    #[cfg(all(test, feature = "test-chain"))]
    pub(crate) fn reuse(&self, map: &mut OpenMapMut<'_>) -> LdEbpfResult<()> {
        bpf_ctx!(map.reuse_fd(self._map.as_fd()), "reuse shaped_chains")?;
        Ok(())
    }

    pub fn set(&self, chain: u16, enabled: bool) -> LdEbpfResult<()> {
        let idx = usize::from(chain);
        if idx >= SHAPED_CHAIN_SLOTS {
            return Err(LandscapeEbpfError::Context {
                context: format!("chain_id {chain} out of shaped_chains range"),
                source: libbpf_rs::Error::from_raw_os_error(libc::EINVAL),
            });
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let word_idx = idx >> 6;
        let mask = 1u64 << (idx & 63);
        unsafe {
            let word_atom = AtomicU64::from_ptr(&raw mut (*self.state_ptr).bits[word_idx]);
            if enabled {
                word_atom.fetch_or(mask, Ordering::Release);
            } else {
                word_atom.fetch_and(!mask, Ordering::Release);
            }
            let mut active = 0u32;
            for w in 0..SHAPED_CHAIN_WORDS {
                let w_atom = AtomicU64::from_ptr(&raw mut (*self.state_ptr).bits[w]);
                active += w_atom.load(Ordering::Acquire).count_ones();
            }
            let fail_safe = AtomicU32::from_ptr(&raw mut (*self.state_ptr).fail_safe_all)
                .load(Ordering::Acquire)
                != 0;
            let count_atom = AtomicU32::from_ptr(&raw mut (*self.state_ptr).active_count);
            count_atom.store(if fail_safe { active.max(1) } else { active }, Ordering::Release);
        }
        Ok(())
    }

    /// Arm or clear conservative fail-safe TC handoff for all WAN chains.
    ///
    /// When enabled, `fail_safe_all` is published BEFORE raising `active_count`
    /// to `popcount.max(1)` so every warm XDP lookup routes via TC handoff until
    /// startup reconciliation succeeds and clears fail-safe mode.
    pub fn set_fail_safe_all(&self, enabled: bool) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            let fs_atom = AtomicU32::from_ptr(&raw mut (*self.state_ptr).fail_safe_all);
            fs_atom.store(u32::from(enabled), Ordering::Release);
            let mut active = 0u32;
            for w in 0..SHAPED_CHAIN_WORDS {
                let w_atom = AtomicU64::from_ptr(&raw mut (*self.state_ptr).bits[w]);
                active += w_atom.load(Ordering::Acquire).count_ones();
            }
            let count_atom = AtomicU32::from_ptr(&raw mut (*self.state_ptr).active_count);
            count_atom.store(if enabled { active.max(1) } else { active }, Ordering::Release);
        }
    }

    pub fn is_fail_safe_all(&self) -> bool {
        unsafe {
            AtomicU32::from_ptr(&raw mut (*self.state_ptr).fail_safe_all).load(Ordering::Acquire)
                != 0
        }
    }

    pub fn is_enabled(&self, chain: u16) -> bool {
        let idx = usize::from(chain);
        if idx >= SHAPED_CHAIN_SLOTS {
            return false;
        }
        let word_idx = idx >> 6;
        let mask = 1u64 << (idx & 63);
        unsafe {
            let w_atom = AtomicU64::from_ptr(&raw mut (*self.state_ptr).bits[word_idx]);
            (w_atom.load(Ordering::Acquire) & mask) != 0
        }
    }

    pub fn active_count(&self) -> u32 {
        unsafe {
            AtomicU32::from_ptr(&raw mut (*self.state_ptr).active_count).load(Ordering::Acquire)
        }
    }
}

pub struct RouteBackbone {
    pub shaped_chains: Arc<ShapedChains>,
    paths: Arc<LandscapeMapPath>,
    /// The one global WAN dispatch-trie controller: owns the
    /// authoritative entry set and publishes through the seed arena that
    /// every intro program shares.
    trie: Arc<WanTrieDispatcher>,
    // TrieTarget: the guard field drops before the skeleton field, so the
    // trie target is detached while the arena mmap is still alive.
    _seed: crate::maps::wan_trie::dispatcher::TrieTarget<
        crate::skel::xdp_wan_intro::XdpWanIntroSkel<'static>,
    >,
    _backing: OwnedOpenObject,
    _exit_wan_skel: crate::skel::xdp_wan_route::XdpWanRouteSkel<'static>,
    _exit_wan_backing: OwnedOpenObject,
    _route_wi: crate::skel::tc_wan_ingress_route::TcWanIngressRouteSkel<'static>,
    _back_wi: OwnedOpenObject,
    /// Shared unpinned route verdict cache (`rt_cache_ctrl_map` +
    /// `rt_cache_arena`), declared last so its userspace mmaps outlive
    /// the skeletons above.
    route_cache: Arc<RouteCache>,
    /// Shared WAN control-plane ringbuf demultiplexer (`wan_ctrl_ringbuf`).
    ctrl_hub: Arc<WanCtrlHub>,
}

impl RouteBackbone {
    /// Create both pin spaces, seed their shared prog-array maps, clear
    /// stale entries left by previous runs, and load the intro/exit
    /// skeletons that every link shares.
    pub(crate) fn new(
        paths: Arc<LandscapeMapPath>,
        wan_trie: Arc<WanTrieDispatcher>,
    ) -> LdEbpfResult<Self> {
        // ── XDP half ──
        std::fs::create_dir_all(&paths.xdp_base).map_err(|e| LandscapeEbpfError::Context {
            context: format!("can not create xdp base dir {}", paths.xdp_base.display()),
            source: e.into(),
        })?;

        // Legacy pin of the pre-trie dispatch hash map: nothing reads it
        // anymore, so reclaim the bpffs entry if a previous run left one.
        let _ = std::fs::remove_file(paths.xdp_base.join("wan_intro_dispatch"));

        let builder = XdpWanIntroSkelBuilder::default();
        let (backing, obj) = OwnedOpenObject::new();
        let mut open_skel = bpf_ctx!(builder.open(obj), "open xdp_wan_intro skeleton")?;

        crate::maps::reuse_pinned_map_or_recreate(
            &mut open_skel.maps.xdp_pipe_root_progs,
            &paths.xdp_pipe_root_progs_path(),
        );
        crate::maps::reuse_pinned_map_or_recreate(
            &mut open_skel.maps.xdp_pipe_exits_wan,
            &paths.xdp_pipe_exits_wan_path(),
        );
        crate::maps::reuse_pinned_map_or_recreate(
            &mut open_skel.maps.xdp_lan_pipe_root_progs,
            &paths.xdp_lan_pipe_root_progs_path(),
        );
        let mut skel = bpf_ctx!(open_skel.load(), "load xdp seed skeleton")?;

        // Register the seed's dispatch-trie arena with the global
        // dispatcher: publishes the current (empty) entry set, so the
        // program is never attached over a stale or zeroed table. A
        // failure aborts manager creation for the same reason.
        let wan_trie_guard = wan_trie.register(mapped_table(&mut skel.maps.wan_trie_arena)?)?;

        // No chains exist in this process yet, so any entry left in these
        // maps belongs to a previous run (crash or kill). Dropping them lets
        // the kernel finally unload the orphaned root/exit programs.
        clear_map_entries(&skel.maps.xdp_pipe_root_progs);
        clear_map_entries(&skel.maps.xdp_lan_pipe_root_progs);
        clear_map_entries(&skel.maps.xdp_pipe_exits_wan);

        let ctrl_ringbuf_handle =
            bpf_ctx!(clone_map_handle(&skel.maps.wan_ctrl_ringbuf), "clone wan_ctrl_ringbuf fd")?;
        let ctrl_hub = Arc::new(WanCtrlHub::new(ctrl_ringbuf_handle));

        // ── Shared unpinned route verdict cache (`rt_cache_ctrl_map` + `rt_cache_arena`) ──
        let route_cache = Arc::new(RouteCache::new()?);

        // ── The from-WAN exit program is loaded once per manager and stays
        // pinned in the shared from-WAN exit slot for the manager's whole
        // lifetime. From-LAN exits are owned by each WAN link chain. ──

        let (exit_wan_skel, exit_wan_backing) = Self::load_wan_exit(&paths, &route_cache)?;
        skel.maps.xdp_pipe_exits_wan.update(
            &0u32.to_ne_bytes(),
            &exit_wan_skel.progs.xdp_wan_route_ingress.as_fd().as_raw_fd().to_ne_bytes(),
            MapFlags::ANY,
        )?;

        // ── TC half ──
        let tc_chain_base = paths.tc_chain_base();
        std::fs::create_dir_all(&tc_chain_base).map_err(|e| LandscapeEbpfError::Context {
            context: format!("can not create tc chain dir {}", tc_chain_base.display()),
            source: e.into(),
        })?;

        // Legacy pin of the pre-trie dispatch hash map: nothing reads it
        // anymore, so reclaim the bpffs entry if a previous run left one.
        let _ = std::fs::remove_file(tc_chain_base.join("wan_intro_dispatch"));

        // ── 1. Create and pin all seed PROG_ARRAY / HASH maps directly in Rust ──

        create_pinned_prog_array(&paths.tc_pipe_root_progs_path(), 1024)?;
        create_pinned_prog_array(&paths.tc_pipe_exits_wan_ingress_path(), 1)?;
        create_pinned_prog_array(&paths.tc_wan_egress_roots_path(), 1024)?;

        // ── 2. Load the shared from-WAN exit skeleton and inject its FD ──

        let (route_wi, back_wi) = Self::init_wan_ingress_route(&paths, &route_cache)?;

        Ok(Self {
            shaped_chains: Arc::new(ShapedChains::new()?),
            paths,
            trie: wan_trie,
            _seed: crate::maps::wan_trie::dispatcher::TrieTarget::from_parts(wan_trie_guard, skel),
            _backing: backing,
            _exit_wan_skel: exit_wan_skel,
            _exit_wan_backing: exit_wan_backing,
            _route_wi: route_wi,
            _back_wi: back_wi,
            route_cache,
            ctrl_hub,
        })
    }

    /// Bind another program's `wan_ctrl_ringbuf` to the seed's shared ringbuf.
    pub(crate) fn reuse_wan_ctrl_ringbuf(&self, map: &mut OpenMapMut<'_>) -> LdEbpfResult<()> {
        let fd = self._seed.skel.maps.wan_ctrl_ringbuf.as_fd();
        map.reuse_fd(fd).map_err(|source| LandscapeEbpfError::Context {
            context: "reuse shared wan_ctrl_ringbuf fd failed".to_string(),
            source,
        })
    }

    /// Shared WAN control-plane ringbuf demultiplexer.
    pub fn ctrl_hub(&self) -> &Arc<WanCtrlHub> {
        &self.ctrl_hub
    }

    /// Bind another program's `wan_trie_arena` to the seed's shared arena.
    pub(crate) fn reuse_wan_trie_map(&self, map: &mut OpenMapMut<'_>) -> LdEbpfResult<()> {
        let fd = self._seed.skel.maps.wan_trie_arena.as_fd();
        map.reuse_fd(fd).map_err(|source| LandscapeEbpfError::Context {
            context: "reuse shared wan_trie_arena fd failed".to_string(),
            source,
        })
    }

    /// Bind another route program's `rt_cache_ctrl_map` and `rt_cache_arena`
    /// to this backbone's shared [`RouteCache`].
    pub(crate) fn reuse_route_cache(
        &self,
        ctrl: &mut OpenMapMut<'_>,
        arena: &mut OpenMapMut<'_>,
    ) -> LdEbpfResult<()> {
        self.route_cache.reuse_maps(ctrl, arena)
    }

    /// Shared unpinned route verdict cache.
    pub fn route_cache(&self) -> &Arc<RouteCache> {
        &self.route_cache
    }

    fn load_wan_exit(
        paths: &LandscapeMapPath,
        route_cache: &RouteCache,
    ) -> LdEbpfResult<(crate::skel::xdp_wan_route::XdpWanRouteSkel<'static>, OwnedOpenObject)> {
        let builder = XdpWanRouteSkelBuilder::default();
        let (backing, obj) = OwnedOpenObject::new();
        let mut open_skel = bpf_ctx!(builder.open(obj), "open xdp_wan_route skeleton")?;

        pin_and_reuse_map(
            &mut open_skel.maps.xdp_pipe_root_progs,
            &paths.xdp_pipe_root_progs_path(),
        )?;
        pin_and_reuse_map(
            &mut open_skel.maps.xdp_lan_pipe_root_progs,
            &paths.xdp_lan_pipe_root_progs_path(),
        )?;
        pin_and_reuse_map(&mut open_skel.maps.flow_match_map, &paths.flow_match_map)?;
        pin_and_reuse_map(&mut open_skel.maps.rt4_lan_map, &paths.rt4_lan_map)?;
        pin_and_reuse_map(&mut open_skel.maps.rt6_lan_map, &paths.rt6_lan_map)?;
        pin_and_reuse_map(&mut open_skel.maps.rt4_flow_target_map, &paths.rt4_flow_target_map)?;
        pin_and_reuse_map(&mut open_skel.maps.rt6_flow_target_map, &paths.rt6_flow_target_map)?;
        pin_and_reuse_map(&mut open_skel.maps.flow4_dns_map, &paths.flow4_dns_map)?;
        pin_and_reuse_map(&mut open_skel.maps.flow6_dns_map, &paths.flow6_dns_map)?;
        pin_and_reuse_map(&mut open_skel.maps.flow4_ip_map, &paths.flow4_ip_map)?;
        pin_and_reuse_map(&mut open_skel.maps.flow6_ip_map, &paths.flow6_ip_map)?;
        pin_and_reuse_map(&mut open_skel.maps.flow_l4_rule_map, &paths.flow_l4_rule_map)?;
        route_cache.reuse_maps(
            &mut open_skel.maps.rt_cache_ctrl_map,
            &mut open_skel.maps.rt_cache_arena,
        )?;
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v4, &paths.ip_mac_v4)?;
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v6, &paths.ip_mac_v6)?;
        pin_and_reuse_map(&mut open_skel.maps.xdp_redirect_able, &paths.xdp_redirect_able)?;

        let skel = bpf_ctx!(open_skel.load(), "load xdp_wan_route skeleton")?;
        Ok((skel, backing))
    }

    fn init_wan_ingress_route(
        paths: &LandscapeMapPath,
        route_cache: &RouteCache,
    ) -> LdEbpfResult<(
        crate::skel::tc_wan_ingress_route::TcWanIngressRouteSkel<'static>,
        OwnedOpenObject,
    )> {
        let builder = TcWanIngressRouteSkelBuilder::default();
        let (back, obj) = OwnedOpenObject::new();
        let mut open_skel = bpf_ctx!(builder.open(obj), "open tc_wan_ingress_route skeleton")?;
        crate::maps::reuse_pinned_map_or_recreate(
            &mut open_skel.maps.tc_pipe_exits_wan_ingress,
            &paths.tc_pipe_exits_wan_ingress_path(),
        );
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.flow_match_map, &paths.flow_match_map),
            "tc_wan_ingress_route pin flow_match_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.rt4_lan_map, &paths.rt4_lan_map),
            "tc_wan_ingress_route pin rt4_lan_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.rt6_lan_map, &paths.rt6_lan_map),
            "tc_wan_ingress_route pin rt6_lan_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.rt4_flow_target_map, &paths.rt4_flow_target_map,),
            "tc_wan_ingress_route pin rt4_flow_target_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.rt6_flow_target_map, &paths.rt6_flow_target_map,),
            "tc_wan_ingress_route pin rt6_flow_target_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.flow4_dns_map, &paths.flow4_dns_map),
            "tc_wan_ingress_route pin flow4_dns_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.flow6_dns_map, &paths.flow6_dns_map),
            "tc_wan_ingress_route pin flow6_dns_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.flow4_ip_map, &paths.flow4_ip_map),
            "tc_wan_ingress_route pin flow4_ip_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.flow6_ip_map, &paths.flow6_ip_map),
            "tc_wan_ingress_route pin flow6_ip_map"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.flow_l4_rule_map, &paths.flow_l4_rule_map),
            "tc_wan_ingress_route pin flow_l4_rule_map"
        )?;
        crate::bpf_ctx!(
            route_cache.reuse_maps(
                &mut open_skel.maps.rt_cache_ctrl_map,
                &mut open_skel.maps.rt_cache_arena,
            ),
            "tc_wan_ingress_route reuse route_cache"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.ip_mac_v4, &paths.ip_mac_v4),
            "tc_wan_ingress_route pin ip_mac_v4"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.ip_mac_v6, &paths.ip_mac_v6),
            "tc_wan_ingress_route pin ip_mac_v6"
        )?;
        crate::bpf_ctx!(
            pin_and_reuse_map(&mut open_skel.maps.xdp_redirect_able, &paths.xdp_redirect_able),
            "tc_wan_ingress_route pin xdp_redirect_able"
        )?;
        let skel = bpf_ctx!(open_skel.load(), "load tc_wan_ingress_route skeleton")?;
        let route_fd = skel.progs.tc_wan_ingress_route.as_fd().as_raw_fd();
        skel.maps.tc_pipe_exits_wan_ingress.update(
            &0u32.to_ne_bytes(),
            &route_fd.to_ne_bytes(),
            MapFlags::ANY,
        )?;
        Ok((skel, back))
    }

    pub(crate) fn paths(&self) -> &Arc<LandscapeMapPath> {
        &self.paths
    }

    /// The global WAN dispatch-trie controller shared by all links.
    pub(crate) fn trie(&self) -> &Arc<WanTrieDispatcher> {
        &self.trie
    }

    /// The seed skeleton's wan-intro dispatch program, for callers
    /// attaching a native XDP link (via
    /// [`crate::xdp_attach::XdpAttach::attach_native`]).
    pub(crate) fn wan_intro_prog(&self) -> &Program<'_> {
        &self._seed.skel.progs.xdp_wan_intro
    }

    /// Register a freshly loaded XDP from-WAN root prog fd under the
    /// link's chain id in the shared root prog array.
    pub(crate) fn register_xdp_wan_root(&self, chain: u16, root_prog_fd: i32) -> LdEbpfResult<()> {
        self._seed.skel.maps.xdp_pipe_root_progs.update(
            &(chain as u32).to_ne_bytes(),
            &root_prog_fd.to_ne_bytes(),
            MapFlags::ANY,
        )?;
        Ok(())
    }

    /// Register a freshly loaded XDP from-LAN root prog fd under the
    /// link's chain id in the shared lan-pipe root prog array.
    pub(crate) fn register_xdp_lan_root(&self, chain: u16, root_prog_fd: i32) -> LdEbpfResult<()> {
        self._seed.skel.maps.xdp_lan_pipe_root_progs.update(
            &(chain as u32).to_ne_bytes(),
            &root_prog_fd.to_ne_bytes(),
            MapFlags::ANY,
        )?;
        Ok(())
    }

    /// Remove the link's chain id from both shared XDP root prog arrays.
    pub(crate) fn unregister_xdp_roots(&self, chain: u16) {
        let slot = (chain as u32).to_ne_bytes();
        let _ = self._seed.skel.maps.xdp_pipe_root_progs.delete(&slot);
        let _ = self._seed.skel.maps.xdp_lan_pipe_root_progs.delete(&slot);
    }
}
