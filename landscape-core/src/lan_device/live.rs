//! The published snapshot is also the base of the live directory. Only entries
//! touched since publication need a second version. New claims shadow base
//! indexes. A reverse lookup checks the current entry, so releasing a key
//! needs neither a second index write nor a tombstone for every address.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ahash::AHashMap;
use landscape_common::event::hub::LanDeviceEvent;
use landscape_common::net::MacAddr;
use uuid::Uuid;

use super::{DirectorySnapshot, LanDeviceEntry};

#[derive(Default)]
pub(super) struct Live {
    pub published: Arc<DirectorySnapshot>,
    /// None hides an expired entry until the next publication.
    pub changed: AHashMap<Uuid, Option<Arc<LanDeviceEntry>>>,
    pub claims: Claims,
    /// A cached scan may outlive a release, even if we missed the original
    /// allocation. Keep the withdrawal time independently of device activity.
    pub withdrawn_ipv4: HashMap<Ipv4Addr, f64>,
    pub events: Vec<LanDeviceEvent>,
}

#[derive(Default)]
pub(super) struct Claims {
    pub mac: AHashMap<MacAddr, Uuid>,
    pub ipv4: AHashMap<Ipv4Addr, Uuid>,
    pub ipv6: AHashMap<Ipv6Addr, Uuid>,
    pub device_id: AHashMap<Uuid, Uuid>,
    pub hostname: AHashMap<String, Uuid>,
}

impl Live {
    pub fn reserve_seed(&mut self, len: usize) {
        self.changed.reserve(len);
        self.claims.mac.reserve(len);
        self.claims.device_id.reserve(len);
    }

    /// A service reload must reconcile unpublished edits as well as the base.
    pub fn entries(&self) -> impl Iterator<Item = &LanDeviceEntry> {
        self.published
            .entries
            .iter()
            .filter(|(id, _)| !self.changed.contains_key(*id))
            .map(|(_, entry)| entry.as_ref())
            .chain(self.changed.values().filter_map(Option::as_deref))
    }

    /// Writers only use ids obtained from a current lookup or just created.
    pub fn entry(&self, id: Uuid) -> &LanDeviceEntry {
        match self.changed.get(&id) {
            Some(entry) => entry.as_deref().expect("live entry"),
            None => &self.published.entries[&id],
        }
    }

    pub fn edit(&mut self, id: Uuid) -> &mut LanDeviceEntry {
        let slot =
            self.changed.entry(id).or_insert_with(|| Some(self.published.entries[&id].clone()));
        Arc::make_mut(slot.as_mut().expect("live entry"))
    }

    fn lookup<'a, K, Q>(
        &'a self,
        key: &Q,
        claims: &AHashMap<K, Uuid>,
        base: &'a HashMap<K, Arc<LanDeviceEntry>>,
        owns: impl FnOnce(&LanDeviceEntry) -> bool,
    ) -> Option<&'a Arc<LanDeviceEntry>>
    where
        K: Hash + Eq + Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if self.changed.is_empty() {
            return base.get(key);
        }
        let entry = if let Some(id) = claims.get(key) {
            self.changed[id].as_ref()?
        } else {
            let old = base.get(key)?;
            let Some(current) = self.changed.get(&old.entry_id) else { return Some(old) };
            current.as_ref()?
        };
        owns(entry).then_some(entry)
    }

    pub fn by_mac(&self, mac: &MacAddr) -> Option<&Arc<LanDeviceEntry>> {
        self.lookup(mac, &self.claims.mac, &self.published.by_mac, |e| e.mac == Some(*mac))
    }

    pub fn by_ipv4(&self, ip: &Ipv4Addr) -> Option<&Arc<LanDeviceEntry>> {
        self.lookup(ip, &self.claims.ipv4, &self.published.by_ipv4, |e| e.ipv4 == Some(*ip))
    }

    pub fn by_ipv6(&self, ip: &Ipv6Addr) -> Option<&Arc<LanDeviceEntry>> {
        self.lookup(ip, &self.claims.ipv6, &self.published.by_ipv6, |e| {
            e.ipv6_addrs.contains_key(ip)
        })
    }

    pub fn by_device_id(&self, id: &Uuid) -> Option<&Arc<LanDeviceEntry>> {
        self.lookup(id, &self.claims.device_id, &self.published.by_device_id, |e| {
            e.device_id == Some(*id)
        })
    }

    pub fn by_hostname(&self, name: &str) -> Option<&Arc<LanDeviceEntry>> {
        self.lookup(name, &self.claims.hostname, &self.published.by_hostname, |e| {
            e.hostname.as_deref() == Some(name)
        })
    }
}
