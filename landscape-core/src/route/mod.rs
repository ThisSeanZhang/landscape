//! IP route state service: tracks WAN/LAN route state, syncs it into the
//! eBPF route maps, and publishes change events.
//!
//! This service owns route state only; it never reads flow rules from the
//! database. Flow-side services push their configs in via
//! [`IpRouteService::sync_flow_wan_targets`] and subscribe to
//! [`WanRouteEvent`] to recompute per-flow WAN target selectors.
//!
//! Module layout:
//! - [`wan`]: WAN route state + change events
//! - [`lan`]: LAN route state
//! - [`local_addr`]: reachable-local-address snapshots ([`LocalAddrView`])
//! - [`flow_target`]: flow-config → WAN target selector join

mod applied;
mod flow_target;
mod health;
mod lan;
mod local_addr;
mod wan;

pub use health::LinkHealths;
pub use landscape_common::event::hub::{WanLinkHealthEvent, WanRouteEvent, WanRouteEventKind};
pub use local_addr::LocalAddrView;

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use arc_swap::ArcSwap;
use landscape_common::event::hub::RouteEventSender;
use landscape_common::route::{
    LanIPv6RouteKey, LanRouteInfo, RouteOwner, RouteTargetInfo, WanRouteTarget,
    dataplane::{NoopRouteTableDataplane, RouteTableDataplane},
};
use tokio::sync::{Mutex, Notify, RwLock};

pub(crate) type ShareRwLock<T> = Arc<RwLock<T>>;
// Reachable local addresses grouped by interface index.
pub(crate) type LocalAddrsByIfindex = HashMap<u32, Arc<Vec<IpAddr>>>;
// One owner (link / container) maps to one active WAN route target
// (route info + owning link's eBPF chain slot).
pub(crate) type WanRoutesByOwner = HashMap<RouteOwner, WanRouteTarget>;
// One owner may publish multiple IPv4 LAN routes; same-subnet routes replace each other.
pub(crate) type Ipv4LanRoutesByOwner = HashMap<String, Vec<LanRouteInfo>>;
// Each IPv6 LAN route is keyed individually to support precise updates and removals.
pub(crate) type Ipv6LanRoutesByKey = HashMap<LanIPv6RouteKey, LanRouteInfo>;

#[derive(Clone)]
pub struct IpRouteService {
    pub(crate) dataplane: Arc<dyn RouteTableDataplane>,
    pub(crate) ipv4_wan_ifaces: ShareRwLock<WanRoutesByOwner>,
    pub(crate) ipv6_wan_ifaces: ShareRwLock<WanRoutesByOwner>,
    route_events: RouteEventSender,
    route_changes: Arc<std::sync::Mutex<applied::RouteChanges>>,
    pub(crate) link_healths_v6: ShareRwLock<health::LinkHealths>,
    pub(crate) link_healths: ShareRwLock<health::LinkHealths>,
    // Active WAN links whose config requests a Flow 0 default route per family.
    // Lets Flow 0 fail over to a healthy backup even while a primary link's
    // session is down/redialing, without promoting backups when no link wants
    // a default route (e.g. `--no-wan-default-route`).
    pub(crate) default_route_intents: ShareRwLock<wan::DefaultRouteIntents>,
    // Serializes Flow 0 eBPF slot updates across concurrent route/health events
    // and deduplicates unchanged writes.
    pub(crate) default_router_sync: Arc<Mutex<wan::DefaultRouterSyncState>>,
    // Serializes per-flow WAN slot updates across route/health observers and
    // config-change refreshes so stale snapshots never overwrite newer state.
    pub(crate) flow_target_sync_lock: Arc<Mutex<()>>,

    pub(crate) ipv4_lan_ifaces: ShareRwLock<Ipv4LanRoutesByOwner>,
    pub(crate) ipv6_lan_ifaces: ShareRwLock<Ipv6LanRoutesByKey>,
    // Last nexthop set successfully pushed into the kernel IPv4 default
    // route; `None` means "kernel state unknown / last sync failed" and
    // forces the next reconcile to run.
    pub(crate) kernel_default_ipv4_cache: ShareRwLock<Option<Vec<RouteTargetInfo>>>,
    // Same cache for the kernel IPv6 default route.
    pub(crate) kernel_default_ipv6_cache: ShareRwLock<Option<Vec<RouteTargetInfo>>>,
    // Last per-WAN SkipRoute policy target set successfully pushed into the
    // kernel; `None` means "kernel state unknown / last sync failed" and
    // forces the next reconcile to run (including startup stale-rule cleanup).
    pub(crate) kernel_wan_policy_ipv4_cache: ShareRwLock<Option<Vec<WanRouteTarget>>>,
    // Wakes the kernel-default-route reconcile loop right after a WAN
    // route change; `notify_one`'s single stored permit coalesces bursts
    // and survives across select iterations.
    pub(crate) kernel_default_notify: Arc<Notify>,
    pub(crate) reachable_local_ipv4_addrs: Arc<ArcSwap<Vec<IpAddr>>>,
    pub(crate) reachable_local_ipv4_addrs_by_ifindex: Arc<ArcSwap<LocalAddrsByIfindex>>,
    pub(crate) reachable_local_ipv6_addrs: Arc<ArcSwap<Vec<IpAddr>>>,
    pub(crate) reachable_local_ipv6_addrs_by_ifindex: Arc<ArcSwap<LocalAddrsByIfindex>>,
}

async fn clone_locked_state<T: Clone>(state: &ShareRwLock<T>) -> T {
    state.read().await.clone()
}

impl IpRouteService {
    /// Standalone service for tools and tests without event subscribers.
    pub fn new(dataplane: Arc<dyn RouteTableDataplane>) -> Self {
        Self::with_events(dataplane, RouteEventSender::default())
    }

    pub fn with_events(
        dataplane: Arc<dyn RouteTableDataplane>,
        route_events: RouteEventSender,
    ) -> Self {
        IpRouteService {
            dataplane,
            ipv4_wan_ifaces: Arc::new(RwLock::new(HashMap::new())),
            ipv6_wan_ifaces: Arc::new(RwLock::new(HashMap::new())),
            route_events,
            route_changes: Default::default(),
            link_healths_v6: Arc::new(RwLock::new(HashMap::new())),
            link_healths: Arc::new(RwLock::new(HashMap::new())),
            default_route_intents: Arc::new(RwLock::new(wan::DefaultRouteIntents::default())),
            default_router_sync: Arc::new(Mutex::new(wan::DefaultRouterSyncState::default())),
            flow_target_sync_lock: Arc::new(Mutex::new(())),
            ipv4_lan_ifaces: Arc::new(RwLock::new(HashMap::new())),
            ipv6_lan_ifaces: Arc::new(RwLock::new(HashMap::new())),
            kernel_default_ipv4_cache: Arc::new(RwLock::new(None)),
            kernel_default_ipv6_cache: Arc::new(RwLock::new(None)),
            kernel_wan_policy_ipv4_cache: Arc::new(RwLock::new(None)),
            kernel_default_notify: Arc::new(Notify::new()),
            reachable_local_ipv4_addrs: Arc::new(ArcSwap::from_pointee(Vec::new())),
            reachable_local_ipv4_addrs_by_ifindex: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            reachable_local_ipv6_addrs: Arc::new(ArcSwap::from_pointee(Vec::new())),
            reachable_local_ipv6_addrs_by_ifindex: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }
}

/// Test-only helper: an [`IpRouteService`] backed by a no-op dataplane.
#[doc(hidden)]
pub fn test_used_ip_route() -> IpRouteService {
    IpRouteService::new(Arc::new(NoopRouteTableDataplane))
}

/// Test-only route service with the same event subscriptions as the application.
#[doc(hidden)]
pub fn test_ip_route_with_events() -> (IpRouteService, landscape_common::event::hub::EventHubHandle)
{
    let hub = landscape_common::event::hub::EventHub::new();
    let service =
        IpRouteService::with_events(Arc::new(NoopRouteTableDataplane), hub.route_sender());
    (service, hub.spawn())
}

#[cfg(test)]
mod tests;
