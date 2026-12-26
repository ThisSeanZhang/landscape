//! Firewall blacklist maps (`firewall_block_ip4_map` / `firewall_block_ip6_map`):
//! sync IP/prefix blacklist entries from config in batch.

use std::{collections::HashSet, net::IpAddr};

use landscape_common::domain::flow::ip_mark::IpConfig;
use landscape_common::domain::wan::firewall::dataplane::{
    BlacklistSyncError, valid_blacklist_prefix,
};
use libbpf_rs::{ErrorKind, MapCore, MapFlags};
use zerocopy::IntoBytes;

use crate::maps::LandscapeMapPath;

use super::types::{FirewallAction, Ipv4LpmKey, Ipv6LpmKey};

pub fn sync_firewall_blacklist(
    paths: &LandscapeMapPath,
    new_ips: Vec<IpConfig>,
    old_ips: Vec<IpConfig>,
) -> Result<(), BlacklistSyncError> {
    let new_set: HashSet<_> = new_ips.into_iter().filter(valid_blacklist_prefix).collect();
    let old_set: HashSet<_> = old_ips.into_iter().filter(valid_blacklist_prefix).collect();

    let to_add: Vec<&IpConfig> = new_set.difference(&old_set).collect();
    let to_del: Vec<&IpConfig> = old_set.difference(&new_set).collect();

    // Split into IPv4 and IPv6
    let (add_v4, add_v6): (Vec<&IpConfig>, Vec<&IpConfig>) =
        to_add.into_iter().partition(|ip| ip.ip.is_ipv4());
    let (del_v4, del_v6): (Vec<&IpConfig>, Vec<&IpConfig>) =
        to_del.into_iter().partition(|ip| ip.ip.is_ipv4());

    sync_both_families(
        || {
            if add_v4.is_empty() && del_v4.is_empty() {
                return Ok(());
            }
            let map = libbpf_rs::MapHandle::from_pinned_path(&paths.firewall_ipv4_block)?;
            delete_blacklist_ipv4(&map, &del_v4)?;
            add_blacklist_ipv4(&map, &add_v4)
        },
        || {
            if add_v6.is_empty() && del_v6.is_empty() {
                return Ok(());
            }
            let map = libbpf_rs::MapHandle::from_pinned_path(&paths.firewall_ipv6_block)?;
            delete_blacklist_ipv6(&map, &del_v6)?;
            add_blacklist_ipv6(&map, &add_v6)
        },
    )
}

fn sync_both_families(
    ipv4: impl FnOnce() -> libbpf_rs::Result<()>,
    ipv6: impl FnOnce() -> libbpf_rs::Result<()>,
) -> Result<(), BlacklistSyncError> {
    match (ipv4(), ipv6()) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(BlacklistSyncError::Ipv4(error.to_string())),
        (Ok(()), Err(error)) => Err(BlacklistSyncError::Ipv6(error.to_string())),
        (Err(v4), Err(v6)) => {
            Err(BlacklistSyncError::Both { ipv4: v4.to_string(), ipv6: v6.to_string() })
        }
    }
}

fn add_blacklist_ipv4<T: MapCore>(map: &T, ips: &[&IpConfig]) -> libbpf_rs::Result<()> {
    if ips.is_empty() {
        return Ok(());
    }

    let mut keys = vec![];
    let mut values = vec![];
    let count = ips.len() as u32;

    for ip in ips {
        if let IpAddr::V4(addr) = ip.ip {
            let key = Ipv4LpmKey { prefixlen: ip.prefix, addr: addr.to_bits().to_be() };
            let value = FirewallAction { mark: 0 };
            keys.extend_from_slice(key.as_bytes());
            values.extend_from_slice(value.as_bytes());
        }
    }

    map.update_batch(&keys, &values, count, MapFlags::ANY, MapFlags::ANY)
}

fn delete_blacklist_ipv4<T: MapCore>(map: &T, ips: &[&IpConfig]) -> libbpf_rs::Result<()> {
    if ips.is_empty() {
        return Ok(());
    }

    let mut keys = vec![];
    let count = ips.len() as u32;

    for ip in ips {
        if let IpAddr::V4(addr) = ip.ip {
            let key = Ipv4LpmKey { prefixlen: ip.prefix, addr: addr.to_bits().to_be() };
            keys.extend_from_slice(key.as_bytes());
        }
    }

    delete_prefixes(map, &keys, count)
}

fn add_blacklist_ipv6<T: MapCore>(map: &T, ips: &[&IpConfig]) -> libbpf_rs::Result<()> {
    if ips.is_empty() {
        return Ok(());
    }

    let mut keys = vec![];
    let mut values = vec![];
    let count = ips.len() as u32;

    for ip in ips {
        if let IpAddr::V6(addr) = ip.ip {
            let mut key = Ipv6LpmKey { prefixlen: ip.prefix, addr: [0u8; 16] };
            key.addr.copy_from_slice(&addr.octets());
            let value = FirewallAction { mark: 0 };
            keys.extend_from_slice(key.as_bytes());
            values.extend_from_slice(value.as_bytes());
        }
    }

    map.update_batch(&keys, &values, count, MapFlags::ANY, MapFlags::ANY)
}

fn delete_blacklist_ipv6<T: MapCore>(map: &T, ips: &[&IpConfig]) -> libbpf_rs::Result<()> {
    if ips.is_empty() {
        return Ok(());
    }

    let mut keys = vec![];
    let count = ips.len() as u32;

    for ip in ips {
        if let IpAddr::V6(addr) = ip.ip {
            let mut key = Ipv6LpmKey { prefixlen: ip.prefix, addr: [0u8; 16] };
            key.addr.copy_from_slice(&addr.octets());
            keys.extend_from_slice(key.as_bytes());
        }
    }

    delete_prefixes(map, &keys, count)
}

// A previous batch can have deleted some keys before a later operation
// failed. A missing key must not prevent the retry from deleting the rest.
fn delete_prefixes<T: MapCore>(map: &T, keys: &[u8], count: u32) -> libbpf_rs::Result<()> {
    match map.delete_batch(keys, count, MapFlags::ANY, MapFlags::ANY) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            for key in keys.chunks_exact(map.key_size() as usize) {
                if let Err(error) = map.delete(key)
                    && error.kind() != ErrorKind::NotFound
                {
                    return Err(error);
                }
            }
            Ok(())
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ipv4_map_does_not_block_ipv6_and_reports_both_failures() {
        let mut updated = false;
        let full = || Err(libbpf_rs::Error::from_raw_os_error(libc::ENOSPC));
        let result = sync_both_families(full, || {
            updated = true;
            Ok(())
        });
        assert!(updated);
        assert!(matches!(result, Err(BlacklistSyncError::Ipv4(_))));
        let error =
            sync_both_families(full, || Err(libbpf_rs::Error::from_raw_os_error(libc::EIO)))
                .unwrap_err();
        let BlacklistSyncError::Both { ipv4, ipv6 } = error else { panic!() };
        assert_eq!(ipv4, std::io::Error::from_raw_os_error(libc::ENOSPC).to_string());
        assert_eq!(ipv6, std::io::Error::from_raw_os_error(libc::EIO).to_string());
    }
}
