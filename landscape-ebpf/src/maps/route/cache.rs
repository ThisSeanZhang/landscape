use std::{
    collections::HashSet,
    net::IpAddr,
    os::fd::{AsFd, AsRawFd},
    path::Path,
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

fn invalidate_lan_cache_v4(path: &Path, remotes: &HashSet<u32>) {
    let Some(map) = open_lan_cache(path) else {
        return;
    };

    let mut stale_keys = Vec::new();
    for raw_key in map.keys() {
        match Route4CacheKey::read_from_bytes(&raw_key) {
            Ok(key) if remotes.contains(&key.remote_addr) => stale_keys.push(key),
            Ok(_) => {}
            Err(_) => {
                tracing::warn!("invalid route4 cache key size {}", raw_key.len());
            }
        }
    }

    for key in &stale_keys {
        match map.delete(key.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!("delete route4 LAN cache entry failed: {e:?}");
            }
        }
    }
    tracing::debug!("invalidated {} IPv4 LAN route cache entries", stale_keys.len());
}

fn invalidate_lan_cache_v6(path: &Path, remotes: &HashSet<[u8; 16]>) {
    let Some(map) = open_lan_cache(path) else {
        return;
    };

    let mut stale_keys = Vec::new();
    for raw_key in map.keys() {
        match Route6CacheKey::read_from_bytes(&raw_key) {
            Ok(key) if remotes.contains(&key.remote_addr) => stale_keys.push(key),
            Ok(_) => {}
            Err(_) => {
                tracing::warn!("invalid route6 cache key size {}", raw_key.len());
            }
        }
    }

    for key in &stale_keys {
        match map.delete(key.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!("delete route6 LAN cache entry failed: {e:?}");
            }
        }
    }
    tracing::debug!("invalidated {} IPv6 LAN route cache entries", stale_keys.len());
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
