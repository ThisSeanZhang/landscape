//! LAN device directory: a single-writer projection that folds device
//! identity (enrolled devices), address assignments (DHCPv4/v6, SLAAC) and
//! passive discovery (ARP scan) into one read-heavy view of "what devices
//! are on my LAN and which addresses do they hold".
//!
//! Layout:
//! * The last published [`DirectorySnapshot`] doubles as the read indexes.
//! * Between ticks, the projection task stages changed entries and new
//!   key bindings. A point read sees both under one read lock. Each event
//!   commits under one write lock before notifying consumers.
//! * On the debounce tick the writer folds just those changes into the
//!   snapshot, copying the maps only if a bulk reader still holds them.
//! * When enrollment and DHCPv4 both lag, repair enrollment before replaying
//!   leases and hostnames. IPv6 and discovery recover independently.
//! * Live and cached ARP answers use the scan start time. Only newer IPv4
//!   claims and withdrawals supersede a scan, regardless of IPv6 activity.
//!
//! Entity resolution: MAC is the strong anchor. Events without a MAC fall
//! back to an IP anchor; when a MAC-anchored entry later claims the same IP,
//! the address simply moves over (the strong anchor absorbs it). Address
//! ownership follows evidence strength — `Static > Lease > Arp` for IPv4,
//! `Static > Dhcpv6 > Slaac` for IPv6 — a weaker claim never displaces a
//! stronger owner, ties go to the latest claim. Anonymous entries (no
//! `device_id`) are garbage-collected after a TTL; enrolled entries stay for
//! the process lifetime.

mod entry;
mod live;
mod resync;
mod snapshot;
mod writer;

pub use entry::{AddressSourceV4, AddressSourceV6, ArpPresence, DhcpLeaseTimes, LanDeviceEntry};
pub use resync::{DirectoryResync, LaggedSources};
pub use snapshot::DirectorySnapshot;

#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use idna::AsciiDenyList;
use landscape_common::LAND_ARP_SCAN_INTERVAL;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::event::hub::{
    EnrolledDeviceEvent, EnrolledDeviceEventReader, IPv4AssignEventReader, IPv6AssignEvent,
    IPv6AssignEventReader, LanDeviceEventSender, LanDiscoveryEventReader,
};
use landscape_common::net::MacAddr;
use landscape_common::utils::time::get_f64_timestamp;
use landscape_common::{concurrency, concurrency::task_label};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

use self::live::Live;

/// Debounce window folding event bursts (PD prefix Flush storms, full-subnet
/// ARP scans) into a single snapshot rebuild.
const SNAPSHOT_DEBOUNCE_MS: u64 = 150;
/// Periodic sweep removing stale anonymous entries.
const GC_INTERVAL_SECS: u64 = 60;
/// Entries without a `device_id` are dropped after being idle this long.
pub(super) const ANONYMOUS_TTL_SECS: f64 = 24.0 * 3600.0;
/// [`ANONYMOUS_TTL_SECS`] on the millisecond clock the entries use.
pub(super) const ANONYMOUS_TTL_MS: f64 = ANONYMOUS_TTL_SECS * 1000.0;
/// How long the current `device_id` holder must be idle before a runtime
/// identity claim (a DHCP-carried device_id) may re-anchor it to a newly
/// observed entry. Identity semantics — deliberately independent of
/// [`ANONYMOUS_TTL_SECS`] (GC semantics). Enrollment events are NOT gated
/// by this: the user's explicit binding re-anchors immediately.
pub(super) const DEVICE_ID_REANCHOR_IDLE_SECS: f64 = 600.0;
/// [`DEVICE_ID_REANCHOR_IDLE_SECS`] on the millisecond clock the entries use.
pub(super) const DEVICE_ID_REANCHOR_IDLE_MS: f64 = DEVICE_ID_REANCHOR_IDLE_SECS * 1000.0;
/// `last_active` freshness window for the `online` heuristic: two ARP scan
/// intervals (debug 10 min, release 2 h) so periodic-scan-only devices do
/// not flap offline between rounds. Active leases and server-tracked
/// DHCPv6 addresses keep a device online independent of this window;
/// SLAAC alone does not (a prefix Flush empties the set before devices
/// re-register) and neither does a lingering ARP-observed IPv4.
pub(super) const ONLINE_WINDOW_MS: f64 = (LAND_ARP_SCAN_INTERVAL * 2) as f64;

pub struct LanDeviceDirectory {
    live: RwLock<Live>,
    watch_tx: watch::Sender<()>,
    /// Change-notification outlet (EventHub `lan_device` domain). Emissions
    /// happen strictly after the change is applied to the live tables
    /// (single-writer apply-then-emit), so read-after-event is consistent.
    event_sender: Option<LanDeviceEventSender>,
    resync: OnceLock<resync::Provider>,
}

impl LanDeviceDirectory {
    pub fn new(
        initial_devices: Vec<EnrolledDevice>,
        event_sender: LanDeviceEventSender,
        device_reader: EnrolledDeviceEventReader,
        ipv4_reader: IPv4AssignEventReader,
        ipv6_reader: IPv6AssignEventReader,
        discovery_reader: LanDiscoveryEventReader,
    ) -> Arc<Self> {
        let directory = Self::from_devices(initial_devices, Some(event_sender));
        directory.spawn_projection(device_reader, ipv4_reader, ipv6_reader, discovery_reader);
        directory
    }

    fn from_devices(
        initial_devices: impl IntoIterator<Item = EnrolledDevice>,
        event_sender: Option<LanDeviceEventSender>,
    ) -> Arc<Self> {
        let (watch_tx, _) = watch::channel(());
        let mut live = Live::default();
        let devices = initial_devices.into_iter();
        live.reserve_seed(devices.size_hint().0);
        for new in devices {
            live.apply_device_event(EnrolledDeviceEvent::Updated { old: None, new });
            writer::send_events(&mut live.events, event_sender.as_ref());
        }
        live.publish();
        Arc::new(Self {
            live: RwLock::new(live),
            watch_tx,
            event_sender,
            resync: OnceLock::new(),
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, Live> {
        self.live.read().expect("LAN device projection panicked")
    }

    fn write(&self) -> RwLockWriteGuard<'_, Live> {
        self.live.write().expect("LAN device projection panicked")
    }

    fn spawn_projection(
        self: &Arc<Self>,
        device_reader: EnrolledDeviceEventReader,
        ipv4_reader: IPv4AssignEventReader,
        ipv6_reader: IPv6AssignEventReader,
        discovery_reader: LanDiscoveryEventReader,
    ) {
        let directory = self.clone();
        concurrency::spawn_task(task_label::task::LAN_DEVICE_DIRECTORY, async move {
            use resync::Source;
            use tokio::time::interval;

            let mut device_reader = device_reader;
            let mut ipv4_reader = ipv4_reader;
            let mut ipv6_reader = ipv6_reader;
            let mut discovery_reader = discovery_reader;
            let mut device_alive = true;
            let mut ipv4_alive = true;
            let mut ipv6_alive = true;
            let mut discovery_alive = true;

            let mut dirty = false;
            let mut recovery = resync::Recovery::default();
            let mut debounce = interval(Duration::from_millis(SNAPSHOT_DEBOUNCE_MS));
            debounce.set_missed_tick_behavior(MissedTickBehavior::Skip);
            debounce.tick().await; // the first tick completes immediately
            let mut gc = interval(Duration::from_secs(GC_INTERVAL_SECS));
            gc.set_missed_tick_behavior(MissedTickBehavior::Delay);
            gc.tick().await;

            loop {
                if !device_alive
                    && !ipv4_alive
                    && !ipv6_alive
                    && !discovery_alive
                    && !(recovery.pending() && directory.resync.get().is_some())
                {
                    // No future debounce tick will publish the last events.
                    if dirty {
                        directory.rebuild_snapshot();
                    }
                    break;
                }
                tokio::select! {
                    result = device_reader.recv(), if device_alive => {
                        dirty |= recovery.receive(result, Source::Devices, &mut device_alive,
                            |event| directory.apply_device_event(event));
                    },
                    result = ipv4_reader.recv(), if ipv4_alive => {
                        dirty |= recovery.receive(result, Source::Ipv4, &mut ipv4_alive,
                            |event| directory.apply_ipv4_event(event));
                    },
                    result = ipv6_reader.recv(), if ipv6_alive => {
                        dirty |= recovery.receive(result, Source::Ipv6, &mut ipv6_alive,
                            |event| directory.apply_ipv6_event(event));
                    },
                    result = discovery_reader.recv(), if discovery_alive => {
                        dirty |= recovery.receive(result, Source::Discovery, &mut discovery_alive,
                            |event| directory.apply_discovery_event(event));
                    },
                    (source, result) = recovery.wait() => {
                        if recovery.complete(source, result, &directory) {
                            directory.rebuild_snapshot();
                            dirty = false;
                        }
                    }
                    _ = debounce.tick() => {
                        recovery.start(&directory);
                        if dirty {
                            directory.rebuild_snapshot();
                            dirty = false;
                        }
                    }
                    _ = gc.tick() => {
                        if directory.sweep_expired(get_f64_timestamp()) {
                            dirty = true;
                        }
                    }
                }
            }
            tracing::info!("lan_device: all event sources closed, projection task stopped");
        });
    }

    // ── Read API ──────────────────────────────────────────────────────────

    /// Latest derived snapshot (may trail the live tables by up to one
    /// debounce window).
    pub fn snapshot(&self) -> Arc<DirectorySnapshot> {
        self.read().published.clone()
    }

    /// Dirty-signal subscription for bulk consumers: coalesced, latest-value
    /// semantics. On wake-up, call [`Self::snapshot`].
    pub fn subscribe_watch(&self) -> watch::Receiver<()> {
        self.watch_tx.subscribe()
    }

    pub fn entry_by_mac(&self, mac: &MacAddr) -> Option<Arc<LanDeviceEntry>> {
        self.read().by_mac(mac).cloned()
    }

    pub fn entry_by_ipv4(&self, ip: &Ipv4Addr) -> Option<Arc<LanDeviceEntry>> {
        self.read().by_ipv4(ip).cloned()
    }

    pub fn entry_by_ipv6(&self, ip: &Ipv6Addr) -> Option<Arc<LanDeviceEntry>> {
        self.read().by_ipv6(ip).cloned()
    }

    pub fn entry_by_device_id(&self, device_id: &Uuid) -> Option<Arc<LanDeviceEntry>> {
        self.read().by_device_id(device_id).cloned()
    }

    /// Hostname lookup; accepts either plain or punycode form.
    pub fn entry_by_hostname(&self, hostname: &str) -> Option<Arc<LanDeviceEntry>> {
        let punycode = idna::domain_to_ascii_cow(hostname.as_bytes(), AsciiDenyList::EMPTY).ok()?;
        self.read().by_hostname(&punycode).cloned()
    }

    // ── Test support ─────────────────────────────────────────────────────
    // Cross-crate fixtures (landscape-dns unit tests and the test_dns_server
    // bin): cfg(test) items are invisible to dependent crates, so these stay
    // compiled unconditionally. Same-crate test helpers live in tests.rs
    // (cfg(test)-only) instead. Not intended for production use.

    #[doc(hidden)]
    pub fn new_for_test() -> Arc<Self> {
        Self::from_devices([], None)
    }

    /// Seeds enrolled devices through the same folding path as production
    /// ([`Self::from_devices`]), so tests in other crates never build the full
    /// config type.
    #[doc(hidden)]
    pub fn new_seeded_for_test(devices: Vec<DirectorySeedDevice>) -> Arc<Self> {
        Self::from_devices(devices.into_iter().map(EnrolledDevice::from), None)
    }

    #[doc(hidden)]
    pub fn apply_ipv6_event_for_test(&self, event: IPv6AssignEvent) {
        self.apply_ipv6_event(event);
    }
}

/// Minimal identity fixture for cross-crate directory tests. Each seed is
/// folded as an [`EnrolledDeviceEvent::Updated`] with a fresh id;
/// wire-observed addresses still enter via the `*_for_test` event helpers.
/// Not intended for production use.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct DirectorySeedDevice {
    pub mac: MacAddr,
    pub hostname: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    /// Enrolled static IPv6 (PD deployments use its interface id as the
    /// address suffix).
    pub ipv6: Option<Ipv6Addr>,
}

impl From<DirectorySeedDevice> for EnrolledDevice {
    fn from(seed: DirectorySeedDevice) -> Self {
        Self {
            id: Uuid::new_v4(),
            update_at: 0.0,
            lan_network_id: Some(Uuid::new_v4()),
            name: "seed".to_string(),
            fake_name: None,
            show_in_topology: false,
            icon: Default::default(),
            remark: None,
            hostname: seed.hostname,
            mac: seed.mac,
            ipv4: seed.ipv4,
            ipv6: seed.ipv6,
            tag_ids: vec![],
            legacy_tags: vec![],
            dhcp_custom_options: vec![],
            dhcp_filter_options: vec![],
        }
    }
}
