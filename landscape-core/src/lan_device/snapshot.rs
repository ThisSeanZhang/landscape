//! The immutable bulk-read view derived from the live tables.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ahash::AHashMap;
use landscape_common::net::MacAddr;
use landscape_common::utils::time::get_f64_timestamp;
use uuid::Uuid;

use super::entry::LanDeviceEntry;
use super::live::Live;

/// An immutable, mutually-consistent cut of the live tables. Bulk consumers
/// (NAT6 refresh, `/lan_devices`) hold one `Arc` of this and iterate freely.
#[derive(Debug, Clone, Default)]
pub struct DirectorySnapshot {
    pub entries: HashMap<Uuid, Arc<LanDeviceEntry>>,
    pub by_mac: HashMap<MacAddr, Arc<LanDeviceEntry>>,
    pub by_ipv4: HashMap<Ipv4Addr, Arc<LanDeviceEntry>>,
    pub by_ipv6: HashMap<Ipv6Addr, Arc<LanDeviceEntry>>,
    pub by_device_id: HashMap<Uuid, Arc<LanDeviceEntry>>,
    /// punycode hostname -> entry (enrolled priority already adjudicated).
    pub by_hostname: HashMap<String, Arc<LanDeviceEntry>>,
    pub built_at: f64,
}

impl DirectorySnapshot {
    /// device_id -> its observed IPv6 set, the shape the static NAT v6 rule
    /// resolver consumes.
    pub fn ipv6_sets_by_device_id(&self) -> HashMap<Uuid, HashSet<Ipv6Addr>> {
        let mut out = HashMap::with_capacity(self.by_device_id.len());
        for (device_id, entry) in &self.by_device_id {
            out.insert(*device_id, entry.ipv6_addrs.keys().copied().collect());
        }
        out
    }

    fn unlink_replaced(&mut self, id: &Uuid, next: Option<&LanDeviceEntry>) {
        let Some(old) = self.entries.get(id) else { return };
        if let Some(mac) = old.mac
            && Some(mac) != next.and_then(|e| e.mac)
        {
            self.by_mac.remove(&mac);
        }
        if let Some(ip) = old.ipv4
            && Some(ip) != next.and_then(|e| e.ipv4)
        {
            self.by_ipv4.remove(&ip);
        }
        for ip in old.ipv6_addrs.keys() {
            if !next.is_some_and(|e| e.ipv6_addrs.contains_key(ip)) {
                self.by_ipv6.remove(ip);
            }
        }
        if let Some(device_id) = old.device_id
            && Some(device_id) != next.and_then(|e| e.device_id)
        {
            self.by_device_id.remove(&device_id);
        }
        if let Some(name) = &old.hostname
            && Some(name) != next.and_then(|e| e.hostname.as_ref())
        {
            self.by_hostname.remove(name);
        }
    }

    fn index(&mut self, entry: Arc<LanDeviceEntry>, names: &mut AHashMap<String, Uuid>) {
        if let Some(mac) = entry.mac {
            self.by_mac.insert(mac, entry.clone());
        }
        if let Some(ip) = entry.ipv4 {
            self.by_ipv4.insert(ip, entry.clone());
        }
        for ip in entry.ipv6_addrs.keys() {
            self.by_ipv6.insert(*ip, entry.clone());
        }
        if let Some(device_id) = entry.device_id {
            self.by_device_id.insert(device_id, entry.clone());
        }
        if let Some(name) = &entry.hostname {
            if let Some((key, _)) = names.remove_entry(name) {
                self.by_hostname.insert(key, entry.clone());
            } else if let Some(slot) = self.by_hostname.get_mut(name) {
                *slot = entry.clone();
            } else {
                // Surviving name carried across a mass expiration.
                self.by_hostname.insert(name.clone(), entry.clone());
            }
        }
        self.entries.insert(entry.entry_id, entry);
    }
}

impl Live {
    /// Fold one debounce window into the public maps. Bulk readers retaining
    /// an older generation force a copy, but point readers never pin the maps.
    pub fn publish(&mut self) {
        // Only the hostname keys have owned buffers worth transferring.
        // Release the other temporary indexes before allocating public maps.
        let claims = &mut self.claims;
        let macs = reset(&mut claims.mac);
        let ipv4 = reset(&mut claims.ipv4);
        let ipv6 = reset(&mut claims.ipv6);
        let devices = reset(&mut claims.device_id);

        // After a mass expiration it is cheaper to carry the survivors over
        // than to copy a pinned generation and unlink every expired key.
        let half = self.published.entries.len() / 2;
        if self.changed.len() > half && self.changed.values().filter(|e| e.is_none()).count() > half
        {
            for (id, entry) in &self.published.entries {
                self.changed.entry(*id).or_insert_with(|| Some(entry.clone()));
            }
            self.changed.retain(|_, entry| entry.is_some());
            self.published = Arc::default();
        }

        let snapshot = Arc::make_mut(&mut self.published);
        snapshot.built_at = get_f64_timestamp();
        // Unlink old keys before installing any new owner. This makes moves
        // and swaps independent of the order in which the hash table drains.
        if !snapshot.entries.is_empty() {
            for (id, replacement) in &self.changed {
                snapshot.unlink_replaced(id, replacement.as_deref());
            }
        }

        // Pre-size new tables and large waves of arrivals. Ordinary refreshes
        // only replace Arc values and reuse the snapshot's hostname strings.
        reserve_growth(&mut snapshot.entries, self.changed.len());
        reserve_growth(&mut snapshot.by_mac, macs);
        reserve_growth(&mut snapshot.by_ipv4, ipv4);
        reserve_growth(&mut snapshot.by_ipv6, ipv6);
        reserve_growth(&mut snapshot.by_device_id, devices);
        reserve_growth(&mut snapshot.by_hostname, claims.hostname.len());

        for (id, replacement) in self.changed.drain() {
            let Some(entry) = replacement else {
                snapshot.entries.remove(&id);
                continue;
            };
            snapshot.index(entry, &mut claims.hostname);
        }

        // Don't retain peak-size buffers after a scan or a mass expiration.
        reset(&mut self.changed);
        reset(&mut claims.hostname);
        compact(&mut snapshot.entries);
        compact(&mut snapshot.by_mac);
        compact(&mut snapshot.by_ipv4);
        compact(&mut snapshot.by_ipv6);
        compact(&mut snapshot.by_device_id);
        compact(&mut snapshot.by_hostname);
    }
}

fn reserve_growth<K: Eq + Hash, V>(map: &mut HashMap<K, V>, incoming: usize) {
    if incoming > map.len() {
        map.reserve(incoming);
    }
}

/// Keep only the smallest staging tables warm for sparse updates.
fn reset<K, V>(map: &mut AHashMap<K, V>) -> usize {
    let len = map.len();
    if map.capacity() > 8 {
        *map = Default::default();
    } else {
        map.clear();
    }
    len
}

pub(super) fn compact<K: Eq + Hash, V>(map: &mut HashMap<K, V>) {
    if map.capacity() > 64 && map.len() < map.capacity() / 4 {
        map.shrink_to_fit();
    }
}
