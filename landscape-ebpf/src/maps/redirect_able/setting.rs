use std::collections::HashMap;

use libbpf_rs::{MapCore, MapFlags};

use crate::maps::LandscapeMapPath;

/// Set `xdp_redirect_able[ifindex] = able`. Returns `true` if the stored state
/// changed (or could not be confirmed unchanged) so callers can invalidate
/// cached `RT_SLOT_FLAG_XDP_REDIRECT` bits without redundant bumps.
pub fn set_xdp_redirect_able(paths: &LandscapeMapPath, ifindex: u32, able: bool) -> bool {
    let map = match libbpf_rs::MapHandle::from_pinned_path(&paths.xdp_redirect_able) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("open xdp_redirect_able map failed: {e}");
            return false;
        }
    };

    let key = ifindex.to_ne_bytes();
    let prev = map
        .lookup(&key, MapFlags::ANY)
        .ok()
        .flatten()
        .and_then(|v| v.get(..4).and_then(|b| b.try_into().ok()).map(u32::from_ne_bytes))
        .map(|v| v != 0);
    let value = u32::from(able).to_ne_bytes();
    if let Err(e) = map.update(&key, &value, MapFlags::ANY) {
        tracing::warn!("set xdp_redirect_able ifindex={ifindex} able={able} failed: {e}");
        return false;
    }
    prev != Some(able)
}

/// Remove `xdp_redirect_able[ifindex]`. Returns `true` if an entry existed and
/// was removed so callers can invalidate stale cached `RT_SLOT_FLAG_XDP_REDIRECT` bits.
pub fn del_xdp_redirect_able(paths: &LandscapeMapPath, ifindex: u32) -> bool {
    let map = match libbpf_rs::MapHandle::from_pinned_path(&paths.xdp_redirect_able) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("open xdp_redirect_able map failed: {e}");
            return false;
        }
    };

    let key = ifindex.to_ne_bytes();
    match map.delete(&key) {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!("delete xdp_redirect_able ifindex={ifindex} failed: {e}");
            false
        }
    }
}

pub fn clear_xdp_redirect_able(paths: &LandscapeMapPath) {
    let map = match libbpf_rs::MapHandle::from_pinned_path(&paths.xdp_redirect_able) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("open xdp_redirect_able map failed: {e}");
            return;
        }
    };

    let keys: Vec<_> = map.keys().collect();
    for key in keys {
        if let Err(e) = map.delete(&key) {
            tracing::debug!("delete xdp_redirect_able key={key:?} failed: {e}");
        }
    }
}

pub fn is_xdp_redirect_able(paths: &LandscapeMapPath, ifindex: u32) -> bool {
    get_xdp_redirect_able(paths, ifindex).unwrap_or(false)
}

pub fn get_xdp_redirect_able(paths: &LandscapeMapPath, ifindex: u32) -> Option<bool> {
    let map = match libbpf_rs::MapHandle::from_pinned_path(&paths.xdp_redirect_able) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("open xdp_redirect_able map failed: {e}");
            return None;
        }
    };

    let key = ifindex.to_ne_bytes();
    match map.lookup(&key, MapFlags::ANY) {
        Ok(Some(value)) => Some(
            value
                .get(..std::mem::size_of::<u32>())
                .and_then(|value| value.try_into().ok())
                .map(u32::from_ne_bytes)
                .unwrap_or(0)
                != 0,
        ),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!("lookup xdp_redirect_able ifindex={ifindex} failed: {e}");
            None
        }
    }
}

pub fn batch_query_xdp_redirect_able(
    paths: &LandscapeMapPath,
    ifindexes: &[u32],
) -> HashMap<u32, bool> {
    let map = match libbpf_rs::MapHandle::from_pinned_path(&paths.xdp_redirect_able) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!("open xdp_redirect_able map failed: {e}");
            return HashMap::new();
        }
    };

    ifindexes
        .iter()
        .filter_map(|&ifindex| {
            let key = ifindex.to_ne_bytes();
            match map.lookup(&key, MapFlags::ANY) {
                Ok(Some(v)) => {
                    let val = v
                        .get(..std::mem::size_of::<u32>())
                        .and_then(|b| b.try_into().ok())
                        .map(u32::from_ne_bytes)
                        .unwrap_or(0);
                    Some((ifindex, val != 0))
                }
                _ => None,
            }
        })
        .collect()
}
