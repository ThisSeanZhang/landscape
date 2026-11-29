use std::{
    collections::HashSet,
    net::IpAddr,
    os::fd::{AsFd, AsRawFd},
    path::Path,
    time::Instant,
};

use libbpf_rs::{MapCore, MapFlags, MapHandle, MapType, libbpf_sys};
use zerocopy::{FromBytes, IntoBytes};

use crate::maps::LandscapeMapPath;
use crate::maps::route::types::{
    Route4CacheKey, Route4CacheValue, Route6CacheKey, Route6CacheValue,
};

/// WAN verdict cache lives at outer slot 0, LAN at slot 1
/// (`rt4/6_cache_map` is an ARRAY_OF_MAPS indexed by cache type).
pub(crate) const WAN_CACHE: u32 = 0;
pub(crate) const LAN_CACHE: u32 = 1;

const DNS_MATCH_MAX_ENTRIES: u32 = 65536;

pub(crate) fn create_inner_map_generic_with_outer<T, K, V>(
    outer_map: &T,
    name: String,
    cache_type: u32,
) where
    T: MapCore,
{
    #[allow(clippy::needless_update)]
    let opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        ..Default::default()
    };

    let key_size = size_of::<K>() as u32;
    let value_size = size_of::<V>() as u32;

    let map = match MapHandle::create(
        MapType::LruHash,
        Some(name.clone()),
        key_size,
        value_size,
        DNS_MATCH_MAX_ENTRIES,
        &opts,
    ) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("create inner LRU map {name} failed, skip cache refresh: {e:?}");
            return;
        }
    };

    let map_fd = map.as_fd().as_raw_fd();

    let key_value = cache_type.as_bytes();
    let value_value = map_fd.as_bytes();

    if let Err(e) = outer_map.update(key_value, value_value, MapFlags::ANY) {
        let last_os_error = std::io::Error::last_os_error();
        tracing::error!("Update outer map failed. Last OS error: {:?}", last_os_error);
        tracing::error!("Libbpf error: {e:?}");
    }
}

/// Create one verdict-cache inner map and insert it into the pinned outer
/// `rt4/6_cache_map` at `path`.
pub(crate) fn create_inner_map_generic<P, K, V>(path: P, name: String, cache_type: u32)
where
    P: AsRef<Path>,
{
    tracing::debug!("rt_cache_map at: {:?}, for: {}", path.as_ref().display(), name);

    let outer_map = match libbpf_rs::MapHandle::from_pinned_path(&path) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!(
                "open pinned outer cache map {} failed, skip cache refresh: {e:?}",
                path.as_ref().display()
            );
            return;
        }
    };
    create_inner_map_generic_with_outer::<_, K, V>(&outer_map, name, cache_type);
}

fn recreate_route_lan_cache_inner_map_impl<T, U>(rt4_cache_map: &T, rt6_cache_map: &U)
where
    T: MapCore,
    U: MapCore,
{
    create_inner_map_generic_with_outer::<_, Route4CacheKey, Route4CacheValue>(
        rt4_cache_map,
        "rt4_cache_lan".into(),
        LAN_CACHE,
    );
    create_inner_map_generic_with_outer::<_, Route6CacheKey, Route6CacheValue>(
        rt6_cache_map,
        "rt6_cache_lan".into(),
        LAN_CACHE,
    );
}

pub(crate) fn recreate_route_lan_cache_inner_map_with_outer_maps<T, U>(
    rt4_cache_map: &T,
    rt6_cache_map: &U,
) where
    T: MapCore,
    U: MapCore,
{
    recreate_route_lan_cache_inner_map_impl(rt4_cache_map, rt6_cache_map);
}

/// 修改了 静态 NAT 需要清理
pub fn recreate_route_wan_cache_inner_map(paths: &LandscapeMapPath) {
    create_inner_map_generic::<_, Route4CacheKey, Route4CacheValue>(
        &paths.rt4_cache_map,
        "rt4_cache_wan".into(),
        WAN_CACHE,
    );
    create_inner_map_generic::<_, Route6CacheKey, Route6CacheValue>(
        &paths.rt6_cache_map,
        "rt6_cache_wan".into(),
        WAN_CACHE,
    );
}

/// 在修改了 DNS 规则， DST IP 规则。 Flow Match 规则后调用
/// 使缓存失效
pub fn recreate_route_lan_cache_inner_map(paths: &LandscapeMapPath) {
    let rt4_cache_map = match libbpf_rs::MapHandle::from_pinned_path(&paths.rt4_cache_map) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("open pinned rt4_cache_map failed, skip lan cache refresh: {e:?}");
            return;
        }
    };
    let rt6_cache_map = match libbpf_rs::MapHandle::from_pinned_path(&paths.rt6_cache_map) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("open pinned rt6_cache_map failed, skip lan cache refresh: {e:?}");
            return;
        }
    };

    recreate_route_lan_cache_inner_map_impl(&rt4_cache_map, &rt6_cache_map);
}

/// Drop only the LAN verdict-cache entries whose remote address received a
/// new DNS mark. A full cache rebuild on every DNS answer would be correct but
/// would throw away unrelated verdicts; this keeps the invalidation precise.
pub(crate) fn invalidate_lan_route_cache_for_remote_ips(paths: &LandscapeMapPath, ips: &[IpAddr]) {
    let (remotes_v4, remotes_v6) = remote_ip_sets(ips);

    if !remotes_v4.is_empty() {
        invalidate_lan_cache_v4(&paths.rt4_cache_map, &remotes_v4);
    }
    if !remotes_v6.is_empty() {
        invalidate_lan_cache_v6(&paths.rt6_cache_map, &remotes_v6);
    }
}

/// Convert the DNS result addresses into the byte layout used by the cached
/// route keys: `__be32` for IPv4 and raw network bytes for IPv6.
fn remote_ip_sets(ips: &[IpAddr]) -> (HashSet<u32>, HashSet<[u8; 16]>) {
    let mut remotes_v4 = HashSet::new();
    let mut remotes_v6 = HashSet::new();
    for ip in ips {
        match ip {
            IpAddr::V4(ip) => {
                remotes_v4.insert(ip.to_bits().to_be());
            }
            IpAddr::V6(ip) => {
                remotes_v6.insert(ip.to_bits().to_be_bytes());
            }
        }
    }
    (remotes_v4, remotes_v6)
}

fn open_lan_cache(path: &Path) -> Option<MapHandle> {
    let outer = match MapHandle::from_pinned_path(path) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("open pinned route cache map {} failed: {e:?}", path.display());
            return None;
        }
    };

    match outer.lookup(LAN_CACHE.as_bytes(), MapFlags::ANY) {
        Ok(Some(fd_bytes)) => {
            let Ok(fd) = i32::read_from_bytes(&fd_bytes) else {
                tracing::warn!("route cache inner map id is malformed for {}", path.display());
                return None;
            };
            match MapHandle::from_map_id(fd as u32) {
                Ok(map) => Some(map),
                Err(e) => {
                    tracing::warn!(
                        "open LAN route cache inner map {} failed: {e:?}",
                        path.display()
                    );
                    None
                }
            }
        }
        Ok(None) => {
            tracing::warn!("LAN route cache inner map missing for {}", path.display());
            None
        }
        Err(e) => {
            tracing::warn!("lookup LAN route cache inner map {} failed: {e:?}", path.display());
            None
        }
    }
}

/// Upper bound on restarts after the LRU evicted the cursor key mid-walk.
/// Each restart rescans from the first key, so keep the cap small.
const KEY_WALK_MAX_RESTARTS: u8 = 4;

struct KeyWalk {
    keys: Vec<Vec<u8>>,
    incomplete: bool,
}

/// Enumerate the inner map's keys without silently dropping the tail.
///
/// `bpf_map_get_next_key` returns `-ENOENT` both when the cursor was the last
/// key and when concurrent LRU eviction removed it; `MapCore::keys()` treats
/// both as the end of iteration, which would abandon the rest of a cache that
/// is being churned by the datapath. A lookup tells the two cases apart and
/// the walk restarts from the first key when the cursor disappeared.
fn walk_keys<T: MapCore>(map: &T) -> KeyWalk {
    let fd = map.as_fd().as_raw_fd();
    walk_keys_with(
        map.key_size() as usize,
        |cursor, next| unsafe {
            let cursor_ptr = cursor.map_or(std::ptr::null(), |key| key.as_ptr().cast());
            libbpf_sys::bpf_map_get_next_key(fd, cursor_ptr, next.as_mut_ptr().cast())
        },
        |key| match map.lookup(key, MapFlags::ANY) {
            Ok(value) => value.is_some(),
            // Treat an unreadable cursor as still present: stopping is the
            // conservative choice, restarting could loop.
            Err(_) => true,
        },
    )
}

fn walk_keys_with<N, X>(key_size: usize, mut next_key: N, mut still_present: X) -> KeyWalk
where
    N: FnMut(Option<&[u8]>, &mut [u8]) -> i32,
    X: FnMut(&[u8]) -> bool,
{
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor: Option<Vec<u8>> = None;
    let mut restarts = 0u8;
    let mut incomplete = false;

    loop {
        let mut next = vec![0u8; key_size];
        if next_key(cursor.as_deref(), &mut next) == 0 {
            cursor = Some(next.clone());
            if seen.insert(next.clone()) {
                keys.push(next);
            }
            continue;
        }

        // `-ENOENT` with no cursor means the map is empty; with a cursor that
        // still exists it means the cursor was the last key. Only a vanished
        // cursor leaves unvisited keys behind.
        let restart = cursor.as_deref().is_some_and(|key| !still_present(key));
        if !restart {
            break;
        }
        if restarts >= KEY_WALK_MAX_RESTARTS {
            incomplete = true;
            break;
        }
        restarts += 1;
        cursor = None;
    }

    KeyWalk { keys, incomplete }
}

fn invalidate_lan_cache_v4(path: &Path, remotes: &HashSet<u32>) {
    let Some(map) = open_lan_cache(path) else {
        return;
    };
    let started = Instant::now();
    let walk = walk_keys(&map);

    let mut stale_keys = Vec::new();
    for raw_key in &walk.keys {
        match Route4CacheKey::read_from_bytes(raw_key) {
            Ok(key) if remotes.contains(&key.remote_addr) => stale_keys.push(key),
            Ok(_) => {}
            Err(_) => {
                tracing::warn!("invalid route4 cache key size {}", raw_key.len());
            }
        }
    }

    let mut removed = 0usize;
    for key in &stale_keys {
        match map.delete(key.as_bytes()) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!("delete route4 LAN cache entry failed: {e:?}");
            }
        }
    }
    tracing::debug!(
        "invalidated {removed} IPv4 LAN route cache entries (scanned {}, incomplete={}) in {:?}",
        walk.keys.len(),
        walk.incomplete,
        started.elapsed()
    );
    if walk.incomplete {
        tracing::warn!(
            "IPv4 LAN route cache invalidation stopped after {} restarts; some stale verdicts may survive",
            KEY_WALK_MAX_RESTARTS
        );
    }
}

fn invalidate_lan_cache_v6(path: &Path, remotes: &HashSet<[u8; 16]>) {
    let Some(map) = open_lan_cache(path) else {
        return;
    };
    let started = Instant::now();
    let walk = walk_keys(&map);

    let mut stale_keys = Vec::new();
    for raw_key in &walk.keys {
        match Route6CacheKey::read_from_bytes(raw_key) {
            Ok(key) if remotes.contains(&key.remote_addr) => stale_keys.push(key),
            Ok(_) => {}
            Err(_) => {
                tracing::warn!("invalid route6 cache key size {}", raw_key.len());
            }
        }
    }

    let mut removed = 0usize;
    for key in &stale_keys {
        match map.delete(key.as_bytes()) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!("delete route6 LAN cache entry failed: {e:?}");
            }
        }
    }
    tracing::debug!(
        "invalidated {removed} IPv6 LAN route cache entries (scanned {}, incomplete={}) in {:?}",
        walk.keys.len(),
        walk.incomplete,
        started.elapsed()
    );
    if walk.incomplete {
        tracing::warn!(
            "IPv6 LAN route cache invalidation stopped after {} restarts; some stale verdicts may survive",
            KEY_WALK_MAX_RESTARTS
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn remote_ip_sets_match_route_cache_key_byte_order() {
        let v4 = Ipv4Addr::new(198, 18, 1, 2);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let (remotes_v4, remotes_v6) =
            remote_ip_sets(&[IpAddr::V4(v4), IpAddr::V6(v6), IpAddr::V4(v4)]);

        assert_eq!(remotes_v4.len(), 1);
        assert_eq!(remotes_v6.len(), 1);
        assert!(remotes_v4.contains(&v4.to_bits().to_be()));

        let key = Route6CacheKey {
            local_addr: [0; 16],
            remote_addr: v6.to_bits().to_be_bytes(),
        };
        assert!(remotes_v6.contains(&key.remote_addr));
    }

    /// Models the kernel contract: `-1` for both "cursor is the last key" and
    /// "cursor is gone", which the walker must tell apart by looking the
    /// cursor up again.
    fn simulated_next(present: &[u8], cursor: Option<&[u8]>, next: &mut [u8]) -> i32 {
        let index = match cursor {
            None => 0,
            Some(current) => match present.iter().position(|key| key == &current[0]) {
                Some(index) => index + 1,
                None => return -1,
            },
        };
        match present.get(index) {
            Some(value) => {
                next[0] = *value;
                0
            }
            None => -1,
        }
    }

    #[test]
    fn key_walk_restarts_when_lru_evicts_the_cursor() {
        let present = RefCell::new(vec![1u8, 2, 3, 4]);
        let mut calls = 0usize;
        let walk = walk_keys_with(
            1,
            |cursor, next| {
                calls += 1;
                if calls == 3 {
                    present.borrow_mut().retain(|key| *key != 2);
                }
                let guard = present.borrow();
                simulated_next(&guard, cursor, next)
            },
            |key| present.borrow().contains(&key[0]),
        );

        assert!(!walk.incomplete);
        let mut visited: Vec<u8> = walk.keys.iter().map(|key| key[0]).collect();
        visited.sort_unstable();
        visited.dedup();
        assert_eq!(visited, vec![1, 2, 3, 4]);
    }

    #[test]
    fn key_walk_reports_incomplete_after_restart_budget() {
        let present = RefCell::new(vec![1u8, 2, 3, 4, 5, 6]);
        let walk = walk_keys_with(
            1,
            |cursor, next| {
                let result = {
                    let guard = present.borrow();
                    simulated_next(&guard, cursor, next)
                };
                if result == 0 {
                    // Evict the cursor after every hop: the next call returns
                    // `-ENOENT` even though keys remain behind it.
                    let key = next[0];
                    present.borrow_mut().retain(|candidate| *candidate != key);
                }
                result
            },
            |key| present.borrow().contains(&key[0]),
        );

        assert!(walk.incomplete);
    }

    #[test]
    fn key_walk_stops_at_last_key_without_restarting() {
        let present = vec![7u8, 8];
        let walk = walk_keys_with(
            1,
            |cursor, next| simulated_next(&present, cursor, next),
            |key| present.contains(&key[0]),
        );

        assert!(!walk.incomplete);
        assert_eq!(walk.keys.len(), 2);
    }
}
