//! One event is one write transaction. Queue the observable changes in fold
//! order, then notify consumers with the lock released. In particular, an
//! address event must carry the device id already bound by that assignment.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ahash::{AHashMap, AHashSet};
use idna::AsciiDenyList;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::event::hub::{
    EnrolledDeviceEvent, IPv4AssignEvent, IPv6AssignEvent, IPv6AssignInfo, LanDeviceChange,
    LanDeviceEvent, LanDeviceEventSender, LanDiscoveryEvent, LanDiscoverySource,
};
use landscape_common::net::MacAddr;
use landscape_common::utils::time::get_f64_timestamp;
use uuid::Uuid;

use super::entry::{
    AddressSourceV4, AddressSourceV6, DhcpLeaseTimes, LanDeviceEntry, ipv6_interface_id,
};
use super::live::Live;
use super::snapshot::compact;
use super::{
    ANONYMOUS_TTL_MS, DEVICE_ID_REANCHOR_IDLE_MS, DirectoryResync, LaggedSources,
    LanDeviceDirectory,
};

impl LanDeviceDirectory {
    fn fold<T>(&self, apply: impl FnOnce(&mut Live) -> T) -> T {
        let mut live = self.write();
        let result = apply(&mut live);
        if !live.events.is_empty() {
            let mut events = std::mem::take(&mut live.events);
            drop(live);
            send_events(&mut events, self.event_sender.as_ref());
            // Reuse the small batch across assignments, but don't keep a
            // whole subnet's worth of GC notifications resident.
            if events.capacity() <= 64 {
                self.write().events = events;
            }
        }
        result
    }

    pub(super) fn apply_device_event(&self, event: EnrolledDeviceEvent) {
        self.fold(|live| live.apply_device_event(event));
    }

    pub(super) fn apply_ipv4_event(&self, event: IPv4AssignEvent) {
        self.fold(|live| live.apply_ipv4_event(event, get_f64_timestamp()));
    }

    pub(super) fn apply_ipv6_event(&self, event: IPv6AssignEvent) {
        self.fold(|live| live.apply_ipv6_event(event));
    }

    pub(super) fn apply_discovery_event(&self, event: LanDiscoveryEvent) {
        self.fold(|live| live.apply_discovery_event(event, get_f64_timestamp()));
    }

    pub(super) fn restore(&self, sources: LaggedSources, mut state: DirectoryResync) {
        // Prepare lookup tables outside the write lock. A MAC seen on more
        // than one LAN should end up with its most recent lease/observation.
        let devices: AHashMap<_, _> = state
            .devices
            .into_iter()
            .filter(|d| d.lan_network_id.is_some())
            .map(|d| (d.id, d))
            .collect();
        state.ipv4.sort_by(|a, b| a.0.total_cmp(&b.0));
        state.discovery.sort_by(|a, b| a.observed_at.total_cmp(&b.observed_at));
        let now = get_f64_timestamp();
        let leases: AHashSet<_> = state.ipv4.iter().map(|(_, info)| info.mac).collect();
        let mut ipv6: AHashMap<_, _> = state
            .ipv6
            .into_iter()
            .map(|mut info| {
                // A static suffix can also have an active DHCPv6 lease.
                info.ips.sort_by_key(|addr| addr.ip);
                info.ips.dedup_by_key(|addr| addr.ip);
                (info.mac, info)
            })
            .collect();
        self.fold(|live| {
            if sources.devices {
                // Remove missing and relocated bindings first, including both
                // sides of a MAC swap. Keep the observed entries in place.
                let withdrawn: Vec<_> = live
                    .entries()
                    .filter_map(|e| {
                        (devices.get(&e.device_id?).map(|d| d.mac) != e.mac).then_some(e.entry_id)
                    })
                    .collect();
                for id in withdrawn {
                    live.strip_enrollment(id);
                }
                for device in devices.into_values() {
                    live.enroll(None, device);
                }
            }
            if sources.ipv4 {
                let expired: Vec<_> = live
                    .entries()
                    .filter(|e| {
                        (e.ipv4_source == Some(AddressSourceV4::Lease) || e.dhcp_lease.is_some())
                            && !e.mac.is_some_and(|mac| leases.contains(&mac))
                    })
                    .map(|e| e.entry_id)
                    .collect();
                for id in expired {
                    let entry = live.entry(id);
                    if entry.ipv4_source == Some(AddressSourceV4::Lease)
                        && let Some(ip) = entry.ipv4
                    {
                        live.withdraw_ipv4(ip, now);
                        live.release_ipv4(id);
                    }
                    if !live.entry(id).hostname_from_enroll {
                        live.clear_hostname(id);
                    }
                    live.edit(id).dhcp_lease = None;
                }
                for (at, info) in state.ipv4 {
                    // The MAC may have a new lease after a missed expiry.
                    // An absent name in a full snapshot withdraws the old one.
                    if info.hostname.is_none()
                        && let Some(entry) = live.by_mac(&info.mac)
                        && !entry.hostname_from_enroll
                    {
                        live.clear_hostname(entry.entry_id);
                    }
                    live.apply_ipv4_event(IPv4AssignEvent::Allocated(info), at);
                }
            }
            if sources.ipv6 {
                // Missing MACs represent lost empty Flushes. Revoke stale
                // owners before arbitration. Avoid flooding the event outlet
                // with clear/re-add pairs for unchanged enrolled devices.
                let cleared: Vec<_> = live
                    .entries()
                    .filter_map(|e| {
                        let mac = e.mac?;
                        if e.device_id.is_some()
                            && let Some(info) = ipv6.get(&mac)
                            && info.ips.len() == e.ipv6_addrs.len()
                            && info.ips.iter().all(|addr| {
                                let source = AddressSourceV6::from_event(
                                    addr.source,
                                    e.enrolled_ipv6_suffix,
                                    addr.ip,
                                );
                                e.ipv6_addrs.get(&addr.ip) == Some(&source)
                            })
                        {
                            ipv6.remove(&mac);
                            return None;
                        }
                        (!e.ipv6_addrs.is_empty()).then_some(e.entry_id)
                    })
                    .collect();
                for id in cleared {
                    live.edit(id).ipv6_addrs = Default::default();
                    live.emit(id, LanDeviceChange::Addresses);
                }
                for info in ipv6.into_values() {
                    live.assign_ipv6(info, true);
                }
            }
            if sources.discovery {
                // A scan is positive evidence only: silence isn't an expiry.
                for event in state.discovery {
                    live.apply_discovery_event(event, now);
                }
            }
        });
    }

    pub(super) fn sweep_expired(&self, now: f64) -> bool {
        self.fold(|live| live.sweep_expired(now))
    }

    pub(super) fn rebuild_snapshot(&self) {
        self.write().publish();
        self.watch_tx.send_replace(());
    }
}

pub(super) fn send_events(events: &mut Vec<LanDeviceEvent>, sender: Option<&LanDeviceEventSender>) {
    for event in events.drain(..) {
        if let Some(sender) = sender
            && let Err(error) = sender.try_send(event)
        {
            tracing::warn!("lan_device: change event outlet full or closed: {error:?}");
        }
    }
}

fn notification(entry: &LanDeviceEntry, change: LanDeviceChange) -> LanDeviceEvent {
    LanDeviceEvent {
        entry_id: entry.entry_id,
        mac: entry.mac,
        device_id: entry.device_id,
        change,
    }
}

fn punycode(name: String) -> Option<String> {
    idna::domain_to_ascii_from_cow(Cow::Owned(name.into_bytes()), AsciiDenyList::EMPTY)
        .ok()
        .map(Cow::into_owned)
}

impl Live {
    fn withdraw_ipv4(&mut self, ip: Ipv4Addr, at: f64) {
        let last = self.withdrawn_ipv4.entry(ip).or_default();
        *last = last.max(at);
    }

    fn emit(&mut self, id: Uuid, change: LanDeviceChange) {
        self.events.push(notification(self.entry(id), change));
    }

    fn create(&mut self, mac: Option<MacAddr>, now: f64) -> Uuid {
        let id = Uuid::new_v4();
        self.changed.insert(id, Some(Arc::new(LanDeviceEntry::new(id, mac, now))));
        if let Some(mac) = mac {
            self.claims.mac.insert(mac, id);
        }
        self.emit(id, LanDeviceChange::Identity);
        id
    }

    fn resolve_mac(&mut self, mac: MacAddr, now: f64) -> Uuid {
        match self.by_mac(&mac) {
            Some(entry) => entry.entry_id,
            None => self.create(Some(mac), now),
        }
    }

    /// Arbitrate before changing the claimant. Enrollment commits the new
    /// address together with identity, after any hostname notifications.
    fn claim_ipv4(&mut self, id: Uuid, ip: Ipv4Addr, source: AddressSourceV4) -> bool {
        if let Some(owner) = self.by_ipv4(&ip) {
            if owner.entry_id == id {
                return true;
            }
            if owner.ipv4_source.is_some_and(|s| s.rank() < source.rank()) {
                return false;
            }
            self.release_ipv4(owner.entry_id);
        }
        self.claims.ipv4.insert(ip, id);
        true
    }

    fn release_ipv4(&mut self, id: Uuid) {
        let entry = self.edit(id);
        entry.ipv4 = None;
        entry.ipv4_source = None;
        self.emit(id, LanDeviceChange::Addresses);
    }

    fn claim_ipv6(&mut self, id: Uuid, ip: Ipv6Addr, source: AddressSourceV6) {
        if let Some(owner) = self.by_ipv6(&ip) {
            let old = owner.ipv6_addrs[&ip];
            if owner.entry_id != id {
                if old.rank() < source.rank() {
                    return;
                }
                self.release_ipv6(owner.entry_id, ip);
            } else if old == source {
                return;
            }
        }
        self.claims.ipv6.insert(ip, id);
        self.edit(id).ipv6_addrs.insert(ip, source);
        self.emit(id, LanDeviceChange::Addresses);
    }

    fn release_ipv6(&mut self, id: Uuid, ip: Ipv6Addr) {
        let addrs = &mut self.edit(id).ipv6_addrs;
        addrs.remove(&ip);
        compact(addrs);
        self.emit(id, LanDeviceChange::Addresses);
    }

    /// Runtime claims can migrate an identity only after its current owner
    /// has gone idle. Explicit enrollment below bypasses this gate.
    fn set_device_id(&mut self, id: Uuid, device_id: Uuid, now: f64) {
        let Some(owner) = self.by_device_id(&device_id) else {
            self.claims.device_id.insert(device_id, id);
            self.edit(id).device_id = Some(device_id);
            self.emit(id, LanDeviceChange::Identity);
            return;
        };
        let previous = owner.entry_id;
        if previous == id {
            return;
        }
        let idle_ms = now - owner.last_active;
        if idle_ms < DEVICE_ID_REANCHOR_IDLE_MS {
            tracing::warn!(
                "lan_device: device_id {device_id} already anchored by active entry {previous} \
                 (idle {:.0}s); entry {id} stays anonymous",
                idle_ms / 1000.0
            );
            return;
        }
        tracing::warn!(
            "lan_device: device_id {device_id} re-anchored from idle entry {previous} \
             (idle {:.0}s) to entry {id}",
            idle_ms / 1000.0
        );
        self.transfer_device_id(previous, id, device_id);
    }

    /// Identity and its enrolled companions move together. Observations stay
    /// on their original entries and the stripped shell becomes GC-eligible.
    fn transfer_device_id(&mut self, from: Uuid, to: Uuid, device_id: Uuid) {
        self.release_static_addresses(from);
        let old = self.edit(from);
        old.device_id = None;
        let name = old.display_name.take();
        let suffix = old.enrolled_ipv6_suffix.take();
        let enrolled = old.hostname_from_enroll;
        self.emit(from, LanDeviceChange::Identity);
        let hostname = if enrolled { self.clear_hostname(from) } else { None };

        self.claims.device_id.insert(device_id, to);
        let new = self.edit(to);
        new.device_id = Some(device_id);
        new.display_name = name;
        new.enrolled_ipv6_suffix = suffix;
        self.emit(to, LanDeviceChange::Identity);
        if hostname.is_some() {
            self.claim_hostname(to, hostname, true);
        }
    }

    fn clear_hostname(&mut self, id: Uuid) -> Option<String> {
        self.entry(id).hostname.as_ref()?;
        let entry = self.edit(id);
        entry.hostname_from_enroll = false;
        let old = entry.hostname.take();
        self.emit(id, LanDeviceChange::Identity);
        old
    }

    fn claim_hostname(&mut self, id: Uuid, hostname: Option<String>, from_enroll: bool) {
        let Some(name) = hostname else {
            self.clear_hostname(id);
            return;
        };
        let current = self.entry(id);
        if current.hostname_from_enroll && !from_enroll {
            return;
        }
        if current.hostname.as_ref() == Some(&name) {
            if current.hostname_from_enroll != from_enroll {
                self.edit(id).hostname_from_enroll = from_enroll;
            }
            return;
        }
        if let Some(owner) = self.by_hostname(&name) {
            if owner.hostname_from_enroll && !from_enroll {
                self.clear_hostname(id);
                return;
            }
            self.clear_hostname(owner.entry_id);
        }
        self.claims.hostname.insert(name.clone(), id);
        let entry = self.edit(id);
        entry.hostname = Some(name);
        entry.hostname_from_enroll = from_enroll;
        self.emit(id, LanDeviceChange::Identity);
    }

    pub(super) fn apply_device_event(&mut self, event: EnrolledDeviceEvent) {
        match event {
            EnrolledDeviceEvent::Updated { old, new } if new.lan_network_id.is_some() => {
                self.enroll(old.as_ref(), new);
            }
            EnrolledDeviceEvent::Updated { old: Some(old), .. }
            | EnrolledDeviceEvent::Deleted { old }
                if old.lan_network_id.is_some() =>
            {
                self.unenroll(old);
            }
            _ => {}
        }
    }

    fn enroll(&mut self, old: Option<&EnrolledDevice>, new: EnrolledDevice) {
        let mac_owner = self.by_mac(&new.mac).map(|e| e.entry_id);
        let holder = self.by_device_id(&new.id).map(|e| e.entry_id);
        let mut mac = new.mac;
        let id = match (holder, mac_owner) {
            (Some(holder), Some(target)) if holder != target => {
                if self.entry(target).device_id.is_some() {
                    // A contradictory update must not steal another binding's
                    // MAC or orphan the current holder's reverse key.
                    tracing::warn!(
                        "lan_device: mac {} is already enrolled as another device; \
                         keeping device {} on entry {holder}",
                        new.mac,
                        new.id
                    );
                    mac = self.entry(holder).mac.expect("enrolled entry has a MAC");
                    holder
                } else {
                    self.transfer_device_id(holder, target, new.id);
                    target
                }
            }
            (Some(holder), _) => holder,
            (None, Some(target)) => target,
            (None, None) => old
                .and_then(|o| self.by_mac(&o.mac))
                .filter(|entry| entry.device_id.is_none())
                .map(|e| e.entry_id)
                // Configuration is not device activity.
                .unwrap_or_else(|| self.create(Some(new.mac), 0.0)),
        };

        if let Some(ip) = new.ipv4 {
            self.claim_ipv4(id, ip, AddressSourceV4::Static);
        } else if self.entry(id).ipv4_source == Some(AddressSourceV4::Static) {
            self.release_ipv4(id);
        }
        if new.hostname.is_some() || self.entry(id).hostname_from_enroll {
            self.claim_hostname(id, new.hostname.and_then(punycode), true);
        }

        let current = self.entry(id);
        let mac_changed = current.mac != Some(mac);
        let id_changed = current.device_id != Some(new.id);
        let identity_changed =
            mac_changed || id_changed || current.display_name.as_ref() != Some(&new.name);
        let address_changed = new.ipv4.is_some() && current.ipv4 != new.ipv4;
        let suffix = new.ipv6.map(ipv6_interface_id);
        if !identity_changed
            && !address_changed
            && current.enrolled_ipv6_suffix == suffix
            && (new.ipv4.is_none() || current.ipv4_source == Some(AddressSourceV4::Static))
        {
            return; // Replaying unchanged configuration needs no private copy.
        }
        if mac_changed {
            self.claims.mac.insert(mac, id);
        }
        if id_changed {
            self.claims.device_id.insert(new.id, id);
        }
        let entry = self.edit(id);
        entry.mac = Some(mac);
        entry.device_id = Some(new.id);
        entry.display_name = Some(new.name);
        entry.enrolled_ipv6_suffix = suffix;
        if let Some(ip) = new.ipv4 {
            entry.ipv4 = Some(ip);
            entry.ipv4_source = Some(AddressSourceV4::Static);
        }
        if address_changed {
            self.emit(id, LanDeviceChange::Addresses);
        }
        if identity_changed {
            self.emit(id, LanDeviceChange::Identity);
        }
    }

    fn unenroll(&mut self, old: EnrolledDevice) {
        let Some(entry) = self.by_device_id(&old.id).or_else(|| self.by_mac(&old.mac)) else {
            return;
        };
        if entry.device_id.is_some_and(|id| id != old.id) {
            return; // delayed deletion for a MAC that has since been rebound
        }
        self.strip_enrollment(entry.entry_id);
    }

    fn strip_enrollment(&mut self, id: Uuid) {
        if self.entry(id).hostname_from_enroll {
            self.clear_hostname(id);
        }
        self.release_static_addresses(id);
        let entry = self.edit(id);
        let identity_changed = entry.device_id.is_some() || entry.display_name.is_some();
        entry.device_id = None;
        entry.display_name = None;
        entry.enrolled_ipv6_suffix = None;
        if identity_changed {
            self.emit(id, LanDeviceChange::Identity);
        }
    }

    fn release_static_addresses(&mut self, id: Uuid) {
        if self.entry(id).ipv4_source == Some(AddressSourceV4::Static) {
            self.release_ipv4(id);
        }
        // Preserve one Addresses notification per removed static address.
        let entry = self.edit(id);
        let before = entry.ipv6_addrs.len();
        entry.ipv6_addrs.retain(|_, source| *source != AddressSourceV6::Static);
        let removed = before - entry.ipv6_addrs.len();
        compact(&mut entry.ipv6_addrs);
        for _ in 0..removed {
            self.emit(id, LanDeviceChange::Addresses);
        }
    }

    fn apply_ipv4_event(&mut self, event: IPv4AssignEvent, now: f64) {
        match event {
            IPv4AssignEvent::Allocated(info) => {
                let id = self.resolve_mac(info.mac, now);
                if let Some(device_id) = info.device_id {
                    self.set_device_id(id, device_id, now);
                }
                let current = self.entry(id);
                let keep_static = current.ipv4_source == Some(AddressSourceV4::Static);
                let same_ip = current.ipv4 == Some(info.ip);
                let previous = current.ipv4;
                let claimed = !keep_static
                    && (same_ip || self.claim_ipv4(id, info.ip, AddressSourceV4::Lease));

                if claimed
                    && !same_ip
                    && let Some(ip) = previous
                {
                    self.withdraw_ipv4(ip, now);
                }
                let entry = self.edit(id);
                if claimed {
                    entry.ipv4 = Some(info.ip);
                    entry.ipv4_source = Some(AddressSourceV4::Lease);
                }
                if claimed || same_ip {
                    entry.last_ipv4_observation = entry.last_ipv4_observation.max(now);
                }
                if !keep_static || same_ip {
                    entry.iface_name = Some(info.iface_name);
                }
                // Even a rejected claim records the server's lease clock.
                entry.last_active = entry.last_active.max(now);
                if let Some(secs) = info.lease_time_secs {
                    entry.dhcp_lease = Some(DhcpLeaseTimes {
                        ip: info.ip,
                        last_request: now,
                        expires: now + f64::from(secs) * 1000.0,
                    });
                }
                if claimed && !same_ip {
                    self.emit(id, LanDeviceChange::Addresses);
                }
                if let Some(name) = info.hostname.and_then(punycode) {
                    self.claim_hostname(id, Some(name), false);
                }
            }
            IPv4AssignEvent::Expired(info) => {
                self.withdraw_ipv4(info.ip, now);
                let Some(entry) = self.by_mac(&info.mac) else { return };
                let id = entry.entry_id;
                let stale = entry.ipv4_source == Some(AddressSourceV4::Lease)
                    && entry.ipv4 != Some(info.ip);
                let clear_name = !stale
                    && !entry.hostname_from_enroll
                    && info
                        .hostname
                        .and_then(punycode)
                        .is_some_and(|h| entry.hostname.as_ref() == Some(&h));
                let clear_clock = entry.dhcp_lease.is_some_and(|lease| lease.ip == info.ip);
                if entry.ipv4 == Some(info.ip) && entry.ipv4_source != Some(AddressSourceV4::Static)
                {
                    self.release_ipv4(id);
                }
                if clear_name {
                    self.clear_hostname(id);
                }
                if clear_clock {
                    self.edit(id).dhcp_lease = None;
                }
            }
        }
    }

    fn apply_ipv6_event(&mut self, event: IPv6AssignEvent) {
        match event {
            IPv6AssignEvent::Allocated(info) => self.assign_ipv6(info, false),
            IPv6AssignEvent::Flush(info) => self.assign_ipv6(info, true),
            IPv6AssignEvent::Expired(info) => {
                let Some(entry) = self.by_mac(&info.mac) else { return };
                let id = entry.entry_id;
                for addr in info.ips {
                    if self.entry(id).ipv6_addrs.contains_key(&addr.ip) {
                        self.release_ipv6(id, addr.ip);
                    }
                }
            }
        }
    }

    fn assign_ipv6(&mut self, info: IPv6AssignInfo, flush: bool) {
        let now = get_f64_timestamp();
        let id = self.resolve_mac(info.mac, if flush { 0.0 } else { now });
        if let Some(device_id) = info.device_id {
            self.set_device_id(id, device_id, now);
        }
        if flush && !self.entry(id).ipv6_addrs.is_empty() {
            self.edit(id).ipv6_addrs.clear();
            self.emit(id, LanDeviceChange::Addresses);
        }
        let suffix = self.entry(id).enrolled_ipv6_suffix;
        for addr in info.ips {
            let source = AddressSourceV6::from_event(addr.source, suffix, addr.ip);
            self.claim_ipv6(id, addr.ip, source);
        }
        let entry = self.edit(id);
        entry.iface_name = Some(info.iface_name);
        if flush {
            compact(&mut entry.ipv6_addrs);
            // Empty flushes withdraw addresses without extending retention.
            if !entry.ipv6_addrs.is_empty() {
                entry.last_nonempty_flush = now;
            }
        } else {
            entry.last_active = now;
        }
    }

    fn apply_discovery_event(&mut self, event: LanDiscoveryEvent, now: f64) {
        // A live batch can be just as stale as a cached one. Reject it before
        // creating an entry or refreshing liveness, including ties on release.
        let at = event.observed_at;
        if let IpAddr::V4(ip) = event.ip
            && (now - at > ANONYMOUS_TTL_MS
                || self.withdrawn_ipv4.get(&ip).is_some_and(|&t| at <= t)
                || self.by_ipv4(&ip).is_some_and(|owner| {
                    owner.mac != event.mac && owner.last_ipv4_observation > at
                }))
        {
            return;
        }
        let id = match event.mac {
            Some(mac) => self.resolve_mac(mac, at),
            None => {
                let owner = match event.ip {
                    IpAddr::V4(ip) => self.by_ipv4(&ip),
                    IpAddr::V6(ip) => self.by_ipv6(&ip),
                };
                owner.map(|e| e.entry_id).unwrap_or_else(|| self.create(None, at))
            }
        };
        match event.ip {
            IpAddr::V4(ip)
                if self.entry(id).ipv4.is_none() && at >= self.entry(id).last_ipv4_observation =>
            {
                if self.claim_ipv4(id, ip, AddressSourceV4::Arp) {
                    let entry = self.edit(id);
                    entry.ipv4 = Some(ip);
                    entry.ipv4_source = Some(AddressSourceV4::Arp);
                    self.emit(id, LanDeviceChange::Addresses);
                }
            }
            IpAddr::V6(ip) if !self.entry(id).ipv6_addrs.contains_key(&ip) => {
                self.claim_ipv6(id, ip, AddressSourceV6::Slaac);
            }
            _ => {}
        }

        // The common scan hit needs only one private edit. Liveness and
        // interface changes are silent, and ND never marks ARP presence.
        let entry = self.edit(id);
        if let IpAddr::V4(ip) = event.ip
            && entry.ipv4 == Some(ip)
        {
            entry.last_ipv4_observation = entry.last_ipv4_observation.max(at);
        }
        if at >= entry.last_active {
            entry.iface_name = Some(event.iface_name);
            entry.last_active = at;
        }
        if event.source == LanDiscoverySource::Arp && entry.arp_last_seen.is_none_or(|t| t <= at) {
            entry.arp_presence.mark_seen(at);
            entry.arp_last_seen = Some(at);
        }
    }

    fn sweep_expired(&mut self, now: f64) -> bool {
        // Recovery rejects scans older than this same window.
        self.withdrawn_ipv4.retain(|_, at| now - *at <= ANONYMOUS_TTL_MS);
        compact(&mut self.withdrawn_ipv4);
        let expired = |entry: &LanDeviceEntry| {
            entry.device_id.is_none()
                && now - entry.last_active.max(entry.last_nonempty_flush) > ANONYMOUS_TTL_MS
        };
        // Visit each current version once. The tombstone hides all reverse
        // keys immediately, including any still present in the published cut.
        let mut removed = false;
        for slot in self.changed.values_mut() {
            if let Some(entry) = slot
                && expired(entry)
            {
                self.events.push(notification(entry, LanDeviceChange::Removed));
                *slot = None;
                removed = true;
            }
        }
        for (id, entry) in &self.published.entries {
            if expired(entry) && !self.changed.contains_key(id) {
                self.events.push(notification(entry, LanDeviceChange::Removed));
                self.changed.insert(*id, None);
                removed = true;
            }
        }
        removed
    }
}
