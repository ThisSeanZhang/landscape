use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd};

use landscape_common::domain::flow::FlowMarkInfo;
use libbpf_rs::{MapCore, MapFlags, MapHandle, MapType, libbpf_sys};
use zerocopy::{FromBytes, IntoBytes};

use crate::maps::{
    FlowDnsIpv4MatchKey, FlowDnsIpv4MatchValue, FlowDnsIpv6MatchKey, FlowDnsIpv6MatchValue,
    LandscapeMapPath,
};

const DNS_MATCH_MAX_ENTRIES: u32 = 10240;

/// Replace the full per-flow DNS mark inner maps (IPv4 and IPv6) for `flow_id`.
///
/// Errors are logged and degraded gracefully instead of panicking so oversized
/// or transiently unavailable maps never crash the DNS/routing daemon.
pub fn refreash_flow_dns_inner_map(
    paths: &LandscapeMapPath,
    flow_id: u32,
    data: Vec<FlowMarkInfo>,
) {
    match MapHandle::from_pinned_path(&paths.flow4_dns_map) {
        Ok(flow_dns_match_map) => {
            if let Err(e) = try_create_flow_dns_inner_map_v4(&flow_dns_match_map, flow_id, &data) {
                tracing::error!(flow_id, "refresh flow4_dns inner map failed: {e:?}");
            }
        }
        Err(e) => {
            tracing::error!(
                flow_id,
                path = %paths.flow4_dns_map.display(),
                "open pinned flow4_dns_map failed during refresh: {e:?}"
            );
        }
    }

    match MapHandle::from_pinned_path(&paths.flow6_dns_map) {
        Ok(flow_dns_match_map) => {
            if let Err(e) = try_create_flow_dns_inner_map_v6(&flow_dns_match_map, flow_id, &data) {
                tracing::error!(flow_id, "refresh flow6_dns inner map failed: {e:?}");
            }
        }
        Err(e) => {
            tracing::error!(
                flow_id,
                path = %paths.flow6_dns_map.display(),
                "open pinned flow6_dns_map failed during refresh: {e:?}"
            );
        }
    }
}

// ==================
// IPv4
//

fn try_create_flow_dns_inner_map_v4<T>(
    flow_dns_outer_map: &T,
    flow_id: u32,
    data: &[FlowMarkInfo],
) -> libbpf_rs::Result<()>
where
    T: MapCore,
{
    #[allow(clippy::needless_update)]
    let opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        ..Default::default()
    };

    let key_size = size_of::<FlowDnsIpv4MatchKey>() as u32;
    let value_size = size_of::<FlowDnsIpv4MatchValue>() as u32;

    let map = MapHandle::create(
        MapType::LruHash,
        Some(format!("flow4_dns_{}", flow_id)),
        key_size,
        value_size,
        DNS_MATCH_MAX_ENTRIES,
        &opts,
    )?;

    update_flow_dns_rules_v4(&map, data)?;
    tracing::debug!("put data in map");

    let map_fd = map.as_fd().as_raw_fd();

    let key_value = flow_id.as_bytes();
    let value_value = map_fd.as_bytes();

    flow_dns_outer_map.update(key_value, value_value, MapFlags::ANY)
}

#[cfg(all(test, any(feature = "test-route", feature = "test-chain", feature = "bench")))]
pub(crate) fn create_flow_dns_inner_map_v4<T>(
    flow_dns_outer_map: &T,
    flow_id: u32,
    data: &[FlowMarkInfo],
) where
    T: MapCore,
{
    if let Err(e) = try_create_flow_dns_inner_map_v4(flow_dns_outer_map, flow_id, data) {
        let last_os_error = std::io::Error::last_os_error();
        tracing::error!(flow_id, ?last_os_error, "create flow4_dns inner map failed: {e:?}");
    }
}

#[allow(clippy::field_reassign_with_default)]
fn update_flow_dns_rules_v4<T>(map: &T, ips: &[FlowMarkInfo]) -> libbpf_rs::Result<()>
where
    T: MapCore,
{
    if ips.is_empty() {
        return Ok(());
    }

    let mut keys = vec![];
    let mut values = vec![];
    let mut count = 0;

    for FlowMarkInfo { ip, mark, priority, qos } in ips.iter() {
        let mut key = FlowDnsIpv4MatchKey::default();
        let mut value = FlowDnsIpv4MatchValue::default();
        value.mark = *mark;
        value.priority = *priority;
        value.qos = *qos;
        match ip {
            std::net::IpAddr::V4(ipv4_addr) => {
                key.addr = ipv4_addr.to_bits().to_be();
            }
            std::net::IpAddr::V6(_) => {
                continue;
            }
        };

        keys.extend_from_slice(key.as_bytes());
        values.extend_from_slice(value.as_bytes());
        count += 1;
    }
    if count > 0 {
        map.update_batch(&keys, &values, count, MapFlags::ANY, MapFlags::ANY)?;
    }
    Ok(())
}

// ==================
// IPv6
//

fn try_create_flow_dns_inner_map_v6<T>(
    flow_dns_outer_map: &T,
    flow_id: u32,
    data: &[FlowMarkInfo],
) -> libbpf_rs::Result<()>
where
    T: MapCore,
{
    #[allow(clippy::needless_update)]
    let opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        ..Default::default()
    };

    let key_size = size_of::<FlowDnsIpv6MatchKey>() as u32;
    let value_size = size_of::<FlowDnsIpv6MatchValue>() as u32;

    let map = MapHandle::create(
        MapType::LruHash,
        Some(format!("flow6_dns_{}", flow_id)),
        key_size,
        value_size,
        DNS_MATCH_MAX_ENTRIES,
        &opts,
    )?;

    update_flow_dns_rules_v6(&map, data)?;
    tracing::debug!("put data in map");

    let map_fd = map.as_fd().as_raw_fd();

    let key_value = flow_id.as_bytes();
    let value_value = map_fd.as_bytes();

    flow_dns_outer_map.update(key_value, value_value, MapFlags::ANY)
}

#[cfg(all(test, any(feature = "test-route", feature = "test-chain", feature = "bench")))]
pub(crate) fn create_flow_dns_inner_map_v6<T>(
    flow_dns_outer_map: &T,
    flow_id: u32,
    data: &[FlowMarkInfo],
) where
    T: MapCore,
{
    if let Err(e) = try_create_flow_dns_inner_map_v6(flow_dns_outer_map, flow_id, data) {
        let last_os_error = std::io::Error::last_os_error();
        tracing::error!(flow_id, ?last_os_error, "create flow6_dns inner map failed: {e:?}");
    }
}

#[allow(clippy::field_reassign_with_default)]
fn update_flow_dns_rules_v6<T>(map: &T, ips: &[FlowMarkInfo]) -> libbpf_rs::Result<()>
where
    T: MapCore,
{
    if ips.is_empty() {
        return Ok(());
    }

    let mut keys = vec![];
    let mut values = vec![];
    let mut count = 0;

    for FlowMarkInfo { ip, mark, priority, qos } in ips.iter() {
        let mut key = FlowDnsIpv6MatchKey::default();
        let mut value = FlowDnsIpv6MatchValue::default();
        value.mark = *mark;
        value.priority = *priority;
        value.qos = *qos;
        match ip {
            std::net::IpAddr::V4(_) => {
                continue;
            }
            std::net::IpAddr::V6(ipv6_addr) => {
                key.addr = ipv6_addr.to_bits().to_be_bytes();
            }
        };

        keys.extend_from_slice(key.as_bytes());
        values.extend_from_slice(value.as_bytes());
        count += 1;
    }
    if count > 0 {
        map.update_batch(&keys, &values, count, MapFlags::ANY, MapFlags::ANY)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv4DedupMark {
    ip: Ipv4Addr,
    mark: u32,
    priority: u16,
    qos: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv6DedupMark {
    ip: Ipv6Addr,
    mark: u32,
    priority: u16,
    qos: u8,
}

/// Partition `data` into deduplicated IPv4 and IPv6 lists using last-write-wins
/// semantics (matching `update_batch` overwrite order) so duplicate IPs in a
/// single batch never trigger redundant lookups or writes.
fn partition_dedup_marks(data: &[FlowMarkInfo]) -> (Vec<Ipv4DedupMark>, Vec<Ipv6DedupMark>) {
    let mut v4: Vec<Ipv4DedupMark> = Vec::new();
    let mut v6: Vec<Ipv6DedupMark> = Vec::new();

    if data.len() <= 32 {
        for FlowMarkInfo { ip, mark, priority, qos } in data {
            match *ip {
                IpAddr::V4(addr) => {
                    if let Some(existing) = v4.iter_mut().find(|e| e.ip == addr) {
                        existing.mark = *mark;
                        existing.priority = *priority;
                        existing.qos = *qos;
                    } else {
                        v4.push(Ipv4DedupMark {
                            ip: addr,
                            mark: *mark,
                            priority: *priority,
                            qos: *qos,
                        });
                    }
                }
                IpAddr::V6(addr) => {
                    if let Some(existing) = v6.iter_mut().find(|e| e.ip == addr) {
                        existing.mark = *mark;
                        existing.priority = *priority;
                        existing.qos = *qos;
                    } else {
                        v6.push(Ipv6DedupMark {
                            ip: addr,
                            mark: *mark,
                            priority: *priority,
                            qos: *qos,
                        });
                    }
                }
            }
        }
    } else {
        let mut idx4: HashMap<Ipv4Addr, usize> = HashMap::new();
        let mut idx6: HashMap<Ipv6Addr, usize> = HashMap::new();
        for FlowMarkInfo { ip, mark, priority, qos } in data {
            match *ip {
                IpAddr::V4(addr) => {
                    if let Some(&pos) = idx4.get(&addr) {
                        v4[pos].mark = *mark;
                        v4[pos].priority = *priority;
                        v4[pos].qos = *qos;
                    } else {
                        idx4.insert(addr, v4.len());
                        v4.push(Ipv4DedupMark {
                            ip: addr,
                            mark: *mark,
                            priority: *priority,
                            qos: *qos,
                        });
                    }
                }
                IpAddr::V6(addr) => {
                    if let Some(&pos) = idx6.get(&addr) {
                        v6[pos].mark = *mark;
                        v6[pos].priority = *priority;
                        v6[pos].qos = *qos;
                    } else {
                        idx6.insert(addr, v6.len());
                        v6.push(Ipv6DedupMark {
                            ip: addr,
                            mark: *mark,
                            priority: *priority,
                            qos: *qos,
                        });
                    }
                }
            }
        }
    }

    (v4, v6)
}

#[allow(clippy::field_reassign_with_default)]
fn diff_and_update_v4_with<L, U>(
    entries: &[Ipv4DedupMark],
    mut lookup: L,
    mut update_batch: U,
) -> libbpf_rs::Result<Vec<IpAddr>>
where
    L: FnMut(&FlowDnsIpv4MatchKey) -> Option<FlowDnsIpv4MatchValue>,
    U: FnMut(&[u8], &[u8], u32) -> libbpf_rs::Result<()>,
{
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    let mut keys = Vec::with_capacity(entries.len() * size_of::<FlowDnsIpv4MatchKey>());
    let mut values = Vec::with_capacity(entries.len() * size_of::<FlowDnsIpv4MatchValue>());
    let mut changed = Vec::new();
    let mut count = 0u32;

    for entry in entries {
        let key = FlowDnsIpv4MatchKey { addr: entry.ip.to_bits().to_be() };
        if let Some(current) = lookup(&key)
            && current.mark == entry.mark
            && current.priority == entry.priority
            && current.qos == entry.qos
        {
            continue;
        }
        let mut value = FlowDnsIpv4MatchValue::default();
        value.mark = entry.mark;
        value.priority = entry.priority;
        value.qos = entry.qos;
        keys.extend_from_slice(key.as_bytes());
        values.extend_from_slice(value.as_bytes());
        changed.push(IpAddr::V4(entry.ip));
        count += 1;
    }

    if count > 0 {
        update_batch(&keys, &values, count)?;
    }

    Ok(changed)
}

#[allow(clippy::field_reassign_with_default)]
fn diff_and_update_v6_with<L, U>(
    entries: &[Ipv6DedupMark],
    mut lookup: L,
    mut update_batch: U,
) -> libbpf_rs::Result<Vec<IpAddr>>
where
    L: FnMut(&FlowDnsIpv6MatchKey) -> Option<FlowDnsIpv6MatchValue>,
    U: FnMut(&[u8], &[u8], u32) -> libbpf_rs::Result<()>,
{
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    let mut keys = Vec::with_capacity(entries.len() * size_of::<FlowDnsIpv6MatchKey>());
    let mut values = Vec::with_capacity(entries.len() * size_of::<FlowDnsIpv6MatchValue>());
    let mut changed = Vec::new();
    let mut count = 0u32;

    for entry in entries {
        let key = FlowDnsIpv6MatchKey { addr: entry.ip.to_bits().to_be_bytes() };
        if let Some(current) = lookup(&key)
            && current.mark == entry.mark
            && current.priority == entry.priority
            && current.qos == entry.qos
        {
            continue;
        }
        let mut value = FlowDnsIpv6MatchValue::default();
        value.mark = entry.mark;
        value.priority = entry.priority;
        value.qos = entry.qos;
        keys.extend_from_slice(key.as_bytes());
        values.extend_from_slice(value.as_bytes());
        changed.push(IpAddr::V6(entry.ip));
        count += 1;
    }

    if count > 0 {
        update_batch(&keys, &values, count)?;
    }

    Ok(changed)
}

fn diff_and_update_flow_dns_v4<T>(
    map: &T,
    entries: &[Ipv4DedupMark],
) -> libbpf_rs::Result<Vec<IpAddr>>
where
    T: MapCore,
{
    diff_and_update_v4_with(
        entries,
        |key| {
            map.lookup(key.as_bytes(), MapFlags::ANY)
                .ok()
                .flatten()
                .and_then(|bytes| FlowDnsIpv4MatchValue::read_from_bytes(&bytes).ok())
        },
        |keys, values, count| map.update_batch(keys, values, count, MapFlags::ANY, MapFlags::ANY),
    )
}

fn diff_and_update_flow_dns_v6<T>(
    map: &T,
    entries: &[Ipv6DedupMark],
) -> libbpf_rs::Result<Vec<IpAddr>>
where
    T: MapCore,
{
    diff_and_update_v6_with(
        entries,
        |key| {
            map.lookup(key.as_bytes(), MapFlags::ANY)
                .ok()
                .flatten()
                .and_then(|bytes| FlowDnsIpv6MatchValue::read_from_bytes(&bytes).ok())
        },
        |keys, values, count| map.update_batch(keys, values, count, MapFlags::ANY, MapFlags::ANY),
    )
}

fn open_flow_dns_inner_map(outer: &MapHandle, flow_id: u32) -> Option<MapHandle> {
    let key_value = flow_id.as_bytes();
    for _ in 0..2 {
        let Ok(Some(fd_id_arr)) = outer.lookup(key_value, MapFlags::ANY) else {
            return None;
        };
        let Ok(map_id) = i32::read_from_bytes(&fd_id_arr) else {
            tracing::warn!(flow_id, "malformed flow-dns inner map id bytes");
            return None;
        };
        match MapHandle::from_map_id(map_id as u32) {
            Ok(map) => return Some(map),
            Err(e) => {
                tracing::debug!(flow_id, map_id, "open flow-dns inner map failed, retrying: {e:?}");
            }
        }
    }
    None
}

/// Incrementally update per-flow DNS mark entries and return only the IPv4/IPv6
/// addresses that were inserted or whose `(mark, priority)` actually changed.
///
/// Entries already present with identical `(mark, priority)` are not rewritten
/// and are omitted from the returned list so callers only invalidate affected
/// LAN route-cache slots.
pub fn update_flow_dns_rule(
    paths: &LandscapeMapPath,
    flow_id: u32,
    data: Vec<FlowMarkInfo>,
) -> Vec<IpAddr> {
    if data.is_empty() {
        return Vec::new();
    }

    let (v4_entries, v6_entries) = partition_dedup_marks(&data);
    let mut changed = Vec::new();

    if !v4_entries.is_empty() {
        match MapHandle::from_pinned_path(&paths.flow4_dns_map) {
            Ok(flow_dns_match_map) => {
                if let Some(map) = open_flow_dns_inner_map(&flow_dns_match_map, flow_id) {
                    match diff_and_update_flow_dns_v4(&map, &v4_entries) {
                        Ok(updated) => changed.extend(updated),
                        Err(e) => {
                            tracing::error!(flow_id, "update flow4_dns inner map failed: {e:?}");
                            changed.extend(v4_entries.iter().map(|e| IpAddr::V4(e.ip)));
                        }
                    }
                } else {
                    let v4_infos: Vec<FlowMarkInfo> = v4_entries
                        .iter()
                        .map(|e| FlowMarkInfo {
                            ip: IpAddr::V4(e.ip),
                            mark: e.mark,
                            priority: e.priority,
                            qos: e.qos,
                        })
                        .collect();
                    if let Err(e) =
                        try_create_flow_dns_inner_map_v4(&flow_dns_match_map, flow_id, &v4_infos)
                    {
                        tracing::error!(flow_id, "create flow4_dns inner map failed: {e:?}");
                    } else {
                        changed.extend(v4_entries.iter().map(|e| IpAddr::V4(e.ip)));
                    }
                }
            }
            Err(e) => {
                tracing::error!(
                    flow_id,
                    path = %paths.flow4_dns_map.display(),
                    "open pinned flow4_dns_map failed: {e:?}"
                );
            }
        }
    }

    if !v6_entries.is_empty() {
        match MapHandle::from_pinned_path(&paths.flow6_dns_map) {
            Ok(flow_dns_match_map) => {
                if let Some(map) = open_flow_dns_inner_map(&flow_dns_match_map, flow_id) {
                    match diff_and_update_flow_dns_v6(&map, &v6_entries) {
                        Ok(updated) => changed.extend(updated),
                        Err(e) => {
                            tracing::error!(flow_id, "update flow6_dns inner map failed: {e:?}");
                            changed.extend(v6_entries.iter().map(|e| IpAddr::V6(e.ip)));
                        }
                    }
                } else {
                    let v6_infos: Vec<FlowMarkInfo> = v6_entries
                        .iter()
                        .map(|e| FlowMarkInfo {
                            ip: IpAddr::V6(e.ip),
                            mark: e.mark,
                            priority: e.priority,
                            qos: e.qos,
                        })
                        .collect();
                    if let Err(e) =
                        try_create_flow_dns_inner_map_v6(&flow_dns_match_map, flow_id, &v6_infos)
                    {
                        tracing::error!(flow_id, "create flow6_dns inner map failed: {e:?}");
                    } else {
                        changed.extend(v6_entries.iter().map(|e| IpAddr::V6(e.ip)));
                    }
                }
            }
            Err(e) => {
                tracing::error!(
                    flow_id,
                    path = %paths.flow6_dns_map.display(),
                    "open pinned flow6_dns_map failed: {e:?}"
                );
            }
        }
    }

    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::str::FromStr;

    fn apply_v4_batch(
        store: &mut HashMap<u32, FlowDnsIpv4MatchValue>,
        keys: &[u8],
        values: &[u8],
        count: u32,
    ) {
        let ksz = size_of::<FlowDnsIpv4MatchKey>();
        let vsz = size_of::<FlowDnsIpv4MatchValue>();
        assert_eq!(keys.len(), ksz * count as usize);
        assert_eq!(values.len(), vsz * count as usize);
        for i in 0..count as usize {
            let k = FlowDnsIpv4MatchKey::read_from_bytes(&keys[i * ksz..(i + 1) * ksz]).unwrap();
            let v =
                FlowDnsIpv4MatchValue::read_from_bytes(&values[i * vsz..(i + 1) * vsz]).unwrap();
            store.insert(k.addr, v);
        }
    }

    fn apply_v6_batch(
        store: &mut HashMap<[u8; 16], FlowDnsIpv6MatchValue>,
        keys: &[u8],
        values: &[u8],
        count: u32,
    ) {
        let ksz = size_of::<FlowDnsIpv6MatchKey>();
        let vsz = size_of::<FlowDnsIpv6MatchValue>();
        assert_eq!(keys.len(), ksz * count as usize);
        assert_eq!(values.len(), vsz * count as usize);
        for i in 0..count as usize {
            let k = FlowDnsIpv6MatchKey::read_from_bytes(&keys[i * ksz..(i + 1) * ksz]).unwrap();
            let v =
                FlowDnsIpv6MatchValue::read_from_bytes(&values[i * vsz..(i + 1) * vsz]).unwrap();
            store.insert(k.addr, v);
        }
    }

    #[test]
    fn diff_and_update_v4_skips_unchanged_writes_and_reports_only_changes() {
        let store: RefCell<HashMap<u32, FlowDnsIpv4MatchValue>> = RefCell::new(HashMap::new());
        let ip1 = Ipv4Addr::new(198, 18, 1, 2);
        let ip2 = Ipv4Addr::new(198, 18, 1, 3);
        let ip3 = Ipv4Addr::new(198, 18, 1, 4);

        // 1. Initial insert writes both IPs and returns both as changed.
        let (v4, _) = partition_dedup_marks(&[
            FlowMarkInfo {
                ip: IpAddr::V4(ip1),
                mark: 0x0305,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V4(ip2),
                mark: 0x0100,
                priority: 200,
                qos: 0,
            },
        ]);
        let mut write_calls = 0usize;
        let changed = diff_and_update_v4_with(
            &v4,
            |k| store.borrow().get(&k.addr).copied(),
            |ks, vs, cnt| {
                write_calls += 1;
                assert_eq!(cnt, 2);
                apply_v4_batch(&mut store.borrow_mut(), ks, vs, cnt);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 1);
        assert_eq!(changed, vec![IpAddr::V4(ip1), IpAddr::V4(ip2)]);

        // 2. Identical (mark, priority) triggers ZERO writes and empty changed list.
        write_calls = 0;
        let changed = diff_and_update_v4_with(
            &v4,
            |k| store.borrow().get(&k.addr).copied(),
            |_, _, _| {
                write_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 0, "unchanged marks must not trigger redundant map writes");
        assert!(changed.is_empty());

        // 3. Mixed batch: ip1 mark changes, ip2 priority changes, ip3 is new,
        //    plus duplicate ip1 entry (last-write-wins).
        let (v4_mixed, _) = partition_dedup_marks(&[
            FlowMarkInfo {
                ip: IpAddr::V4(ip1),
                mark: 0x0200,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V4(ip1),
                mark: 0x0307,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V4(ip2),
                mark: 0x0100,
                priority: 50,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V4(ip3),
                mark: 0x0305,
                priority: 100,
                qos: 0,
            },
        ]);
        write_calls = 0;
        let changed = diff_and_update_v4_with(
            &v4_mixed,
            |k| store.borrow().get(&k.addr).copied(),
            |ks, vs, cnt| {
                write_calls += 1;
                assert_eq!(cnt, 3);
                apply_v4_batch(&mut store.borrow_mut(), ks, vs, cnt);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 1);
        assert_eq!(changed, vec![IpAddr::V4(ip1), IpAddr::V4(ip2), IpAddr::V4(ip3)]);
        assert_eq!(store.borrow()[&ip1.to_bits().to_be()].mark, 0x0307);
        assert_eq!(store.borrow()[&ip2.to_bits().to_be()].priority, 50);

        // 4. Duplicate ip1 whose final value equals existing value causes zero writes.
        let (v4_noop, _) = partition_dedup_marks(&[
            FlowMarkInfo {
                ip: IpAddr::V4(ip1),
                mark: 0x0200,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V4(ip1),
                mark: 0x0307,
                priority: 100,
                qos: 0,
            },
        ]);
        write_calls = 0;
        let changed = diff_and_update_v4_with(
            &v4_noop,
            |k| store.borrow().get(&k.addr).copied(),
            |_, _, _| {
                write_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 0);
        assert!(changed.is_empty());
    }

    #[test]
    fn diff_and_update_v6_skips_unchanged_writes_and_reports_only_changes() {
        let store: RefCell<HashMap<[u8; 16], FlowDnsIpv6MatchValue>> = RefCell::new(HashMap::new());
        let ip1 = Ipv6Addr::from_str("2001:db8:feed::1").unwrap();
        let ip2 = Ipv6Addr::from_str("2001:db8:feed::2").unwrap();

        let (_, v6) = partition_dedup_marks(&[
            FlowMarkInfo {
                ip: IpAddr::V6(ip1),
                mark: 0x0305,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V6(ip2),
                mark: 0x0100,
                priority: 150,
                qos: 0,
            },
        ]);
        let mut write_calls = 0usize;
        let changed = diff_and_update_v6_with(
            &v6,
            |k| store.borrow().get(&k.addr).copied(),
            |ks, vs, cnt| {
                write_calls += 1;
                assert_eq!(cnt, 2);
                apply_v6_batch(&mut store.borrow_mut(), ks, vs, cnt);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 1);
        assert_eq!(changed, vec![IpAddr::V6(ip1), IpAddr::V6(ip2)]);

        // Re-applying same values skips write completely.
        write_calls = 0;
        let changed = diff_and_update_v6_with(
            &v6,
            |k| store.borrow().get(&k.addr).copied(),
            |_, _, _| {
                write_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 0);
        assert!(changed.is_empty());

        // Only ip2 changes mark; ip1 is unchanged -> batch count must be 1.
        let (_, v6_partial) = partition_dedup_marks(&[
            FlowMarkInfo {
                ip: IpAddr::V6(ip1),
                mark: 0x0305,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V6(ip2),
                mark: 0x0308,
                priority: 150,
                qos: 0,
            },
        ]);
        write_calls = 0;
        let changed = diff_and_update_v6_with(
            &v6_partial,
            |k| store.borrow().get(&k.addr).copied(),
            |ks, vs, cnt| {
                write_calls += 1;
                assert_eq!(cnt, 1);
                apply_v6_batch(&mut store.borrow_mut(), ks, vs, cnt);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 1);
        assert_eq!(changed, vec![IpAddr::V6(ip2)]);
        assert_eq!(store.borrow()[&ip2.to_bits().to_be_bytes()].mark, 0x0308);
    }

    #[test]
    fn partition_dedup_marks_handles_large_batches_last_write_wins() {
        let mut batch = Vec::new();
        for i in 1..=40u8 {
            batch.push(FlowMarkInfo {
                ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, i)),
                mark: 0x0100,
                priority: 200,

                qos: 0,
            });
        }
        // Overwrite entry 5 via HashMap dedup path (> 32 entries).
        batch.push(FlowMarkInfo {
            ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
            mark: 0x0305,
            priority: 10,

            qos: 0,
        });
        batch.push(FlowMarkInfo {
            ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            mark: 0x0306,
            priority: 20,

            qos: 0,
        });

        let (v4, v6) = partition_dedup_marks(&batch);
        assert_eq!(v4.len(), 40);
        assert_eq!(v6.len(), 1);
        let entry5 = v4.iter().find(|e| e.ip == Ipv4Addr::new(198, 18, 0, 5)).unwrap();
        assert_eq!(entry5.mark, 0x0305);
        assert_eq!(entry5.priority, 10);
    }

    #[test]
    fn missing_pinned_maps_degrade_gracefully_without_panicking() {
        let missing_root = std::path::Path::new("/nonexistent/landscape-flow-dns-test-root");
        let paths = LandscapeMapPath::from_root(missing_root);
        let sample = vec![
            FlowMarkInfo {
                ip: IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9)),
                mark: 0x0305,
                priority: 100,

                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x9, 0, 0, 0, 0, 9)),
                mark: 0x0305,
                priority: 100,

                qos: 0,
            },
        ];

        assert!(update_flow_dns_rule(&paths, 0, sample.clone()).is_empty());
        refreash_flow_dns_inner_map(&paths, 0, sample);
    }

    #[test]
    fn diff_and_update_v4_rewrites_when_only_qos_changes() {
        // A rule that keeps its mark and priority but changes its CAKE class
        // must still be re-pushed; otherwise the map keeps the stale tin.
        let store: RefCell<HashMap<u32, FlowDnsIpv4MatchValue>> = RefCell::new(HashMap::new());
        let ip = Ipv4Addr::new(198, 18, 5, 5);

        let (v4, _) = partition_dedup_marks(&[FlowMarkInfo {
            ip: IpAddr::V4(ip),
            mark: 0x0305,
            priority: 100,
            qos: 2,
        }]);
        let mut write_calls = 0usize;
        let changed = diff_and_update_v4_with(
            &v4,
            |k| store.borrow().get(&k.addr).copied(),
            |ks, vs, cnt| {
                write_calls += 1;
                assert_eq!(cnt, 1);
                apply_v4_batch(&mut store.borrow_mut(), ks, vs, cnt);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 1);
        assert_eq!(changed, vec![IpAddr::V4(ip)]);

        // Same mark/priority, only the qos (tin) changes from BestEffort to Voice.
        let (v4_qos, _) = partition_dedup_marks(&[FlowMarkInfo {
            ip: IpAddr::V4(ip),
            mark: 0x0305,
            priority: 100,
            qos: 4,
        }]);
        write_calls = 0;
        let changed = diff_and_update_v4_with(
            &v4_qos,
            |k| store.borrow().get(&k.addr).copied(),
            |ks, vs, cnt| {
                write_calls += 1;
                apply_v4_batch(&mut store.borrow_mut(), ks, vs, cnt);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 1, "qos-only change must trigger a map write");
        assert_eq!(changed, vec![IpAddr::V4(ip)]);
        assert_eq!(store.borrow().get(&ip.to_bits().to_be()).unwrap().qos, 4);

        write_calls = 0;
        let changed = diff_and_update_v4_with(
            &v4_qos,
            |k| store.borrow().get(&k.addr).copied(),
            |_, _, _| {
                write_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(write_calls, 0);
        assert!(changed.is_empty());
    }
}
