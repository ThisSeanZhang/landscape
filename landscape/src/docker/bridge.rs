use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use landscape_common::{
    LANDSCAPE_DEFAULT_LAN_NAME,
    database::store::ConfigStore,
    domain::iface::{DeviceKind, SysIface},
    ebpf::DataplaneGuard,
    net::MacAddr,
    route::{LanIPv6RouteKey, LanRouteInfo},
    system::docker::{
        dataplane::ContainerIngressDataplane,
        network::{LandscapeDockerNetwork, ipv6_subnet_network},
    },
};
use landscape_database::provider::LandscapeDBServiceProvider;

pub use landscape_common::system::docker::{
    CONTAINER_BRIDGE_OWNER_PREFIX, container_bridge_owner, is_container_bridge_owner,
};

use crate::{
    LandscapeSingleIpInfo, addresses_by_iface_id,
    docker::network::{is_bridge_network_driver, match_host_bridge_by_ipam},
    get_all_devices, get_iface_by_index, get_iface_by_name,
    sys_service::route::IpRouteService,
};

const MAX_STOP_SEQ_ENTRIES: usize = 1024;
const STOP_SEQ_RETAIN_WINDOW: u64 = 512;

/// Quiet non-blocking check for whether a host network interface still exists
/// (used when deciding if netavark tore down a lazy container bridge after the
/// last container exited).
pub fn host_iface_exists(iface_name: &str) -> bool {
    let Ok(c_name) = std::ffi::CString::new(iface_name) else {
        return false;
    };
    unsafe { libc::if_nametoindex(c_name.as_ptr()) != 0 }
}

/// Quiet non-blocking check for whether a host interface index still exists.
pub fn host_iface_exists_by_index(ifindex: u32) -> bool {
    if ifindex == 0 {
        return false;
    }
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    unsafe { !libc::if_indextoname(ifindex, name_buf.as_mut_ptr()).is_null() }
}

/// Snapshot of Landscape-managed host interface names loaded from persistent
/// configuration stores so custom host LAN bridges (e.g. `br0`) remain
/// protected even before DHCPv4/LanIPv6 publish runtime routes or when DHCPv4
/// is disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectedHostIfaces {
    Known(HashSet<String>),
    /// Backing store query failed: callers must fail closed and treat candidate
    /// bridges as protected rather than risking overwriting a host LAN bridge.
    Unavailable,
}

#[async_trait::async_trait]
pub trait ProtectedHostIfaceSource: Send + Sync {
    async fn protected_ifaces(&self) -> ProtectedHostIfaces;
}

/// Database-backed [`ProtectedHostIfaceSource`] reading managed host interfaces
/// and LAN service target interfaces from SQLite.
#[derive(Clone)]
pub struct DbProtectedHostIfaceSource {
    db: LandscapeDBServiceProvider,
}

impl DbProtectedHostIfaceSource {
    pub fn new(db: LandscapeDBServiceProvider) -> Self {
        Self { db }
    }
}

#[async_trait::async_trait]
impl ProtectedHostIfaceSource for DbProtectedHostIfaceSource {
    async fn protected_ifaces(&self) -> ProtectedHostIfaces {
        let mut protected = HashSet::new();

        match self.db.iface_store().list().await {
            Ok(ifaces) => {
                for iface in ifaces {
                    protected.insert(iface.name);
                    if let Some(controller) = iface.controller_name
                        && !controller.is_empty()
                    {
                        protected.insert(controller);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    "failed to list managed ifaces from DB; failing closed for bridge protection: {e}"
                );
                return ProtectedHostIfaces::Unavailable;
            }
        }

        match self.db.route_lan_service_store().list().await {
            Ok(configs) => {
                for cfg in configs {
                    protected.insert(cfg.iface_name);
                }
            }
            Err(e) => {
                tracing::warn!(
                    "failed to list route_lan services from DB; failing closed for bridge protection: {e}"
                );
                return ProtectedHostIfaces::Unavailable;
            }
        }

        match self.db.dhcp_v4_server_store().list().await {
            Ok(configs) => {
                for cfg in configs {
                    protected.insert(cfg.iface_name);
                }
            }
            Err(e) => {
                tracing::warn!(
                    "failed to list dhcp_v4 services from DB; failing closed for bridge protection: {e}"
                );
                return ProtectedHostIfaces::Unavailable;
            }
        }

        match self.db.lan_ipv6_v2_service_store().list().await {
            Ok(configs) => {
                for cfg in configs {
                    // Landscape's ZoneChecker explicitly permits enabling LanIPv6
                    // on `docker0` without declaring `docker0` as a host interface.
                    // Keep `docker0` eligible for container IPv4/TC management while
                    // multi-owner IPv6 route isolation protects its LanIPv6 routes.
                    if cfg.iface_name != "docker0" {
                        protected.insert(cfg.iface_name);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    "failed to list lan_ipv6 services from DB; failing closed for bridge protection: {e}"
                );
                return ProtectedHostIfaces::Unavailable;
            }
        }

        ProtectedHostIfaces::Known(protected)
    }
}

/// Static [`ProtectedHostIfaceSource`] for deterministic unit tests.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct StaticProtectedHostIfaceSource {
    result: ProtectedHostIfaces,
}

#[cfg(test)]
impl StaticProtectedHostIfaceSource {
    pub(crate) fn empty() -> Self {
        Self { result: ProtectedHostIfaces::Known(HashSet::new()) }
    }

    pub(crate) fn unavailable() -> Self {
        Self { result: ProtectedHostIfaces::Unavailable }
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl ProtectedHostIfaceSource for StaticProtectedHostIfaceSource {
    async fn protected_ifaces(&self) -> ProtectedHostIfaces {
        self.result.clone()
    }
}

#[derive(Debug, Clone)]
pub struct BridgeSnapshot {
    pub ifindex: u32,
    pub name: String,
    pub mac: Option<MacAddr>,
    pub ipv4_routes: Vec<LanRouteInfo>,
    pub ipv6_routes: Vec<(LanIPv6RouteKey, LanRouteInfo)>,
}

#[derive(Debug, Clone)]
pub enum PeerVethProbe {
    /// The host peer interface no longer exists (container already exited).
    NotFound { ifindex: u32 },
    /// The host peer interface exists, but is not a `veth` (e.g. macvlan/ipvlan).
    NotVeth { ifindex: u32 },
    /// The host peer interface is a live `veth`, optionally enslaved to a bridge.
    Veth { veth_ifindex: u32, master_bridge: Option<BridgeSnapshot> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollOutcome {
    /// Enrollment completed cleanly; caller may expose `WanRouteTarget::netns`.
    Enrolled,
    /// Peer interface vanished or TC attach failed; caller must NOT expose a
    /// stale `WanRouteTarget::netns`.
    Aborted,
}

fn is_usable_bridge_ipv4(ip: Ipv4Addr, prefix_len: u8) -> bool {
    (1..=32).contains(&prefix_len)
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

fn is_usable_bridge_ipv6(ip: Ipv6Addr, prefix_len: u8) -> bool {
    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    (1..=128).contains(&prefix_len)
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_link_local
}

/// Extract usable IPv4 and IPv6 LAN routes from Netlink addresses assigned to a
/// container bridge interface.
pub fn extract_bridge_lan_routes(
    bridge_ifindex: u32,
    bridge_name: &str,
    bridge_mac: Option<MacAddr>,
    addrs: &[LandscapeSingleIpInfo],
) -> (Vec<LanRouteInfo>, Vec<(LanIPv6RouteKey, LanRouteInfo)>) {
    let mut ipv4_routes: Vec<LanRouteInfo> = Vec::new();
    let mut ipv6_routes: Vec<(LanIPv6RouteKey, LanRouteInfo)> = Vec::new();
    let mut seen_v6_keys: HashSet<LanIPv6RouteKey> = HashSet::new();

    for addr in addrs {
        match addr.address {
            IpAddr::V4(v4) if is_usable_bridge_ipv4(v4, addr.prefix_len) => {
                let candidate = LanRouteInfo::docker_lan_with_mac(
                    bridge_ifindex,
                    bridge_name,
                    IpAddr::V4(v4),
                    addr.prefix_len,
                    bridge_mac,
                );
                if !ipv4_routes.iter().any(|existing| existing.is_same_subnet(&candidate)) {
                    ipv4_routes.push(candidate);
                }
            }
            IpAddr::V6(v6) if is_usable_bridge_ipv6(v6, addr.prefix_len) => {
                let key = LanIPv6RouteKey {
                    iface_name: bridge_name.to_string(),
                    subnet: ipv6_subnet_network(v6, addr.prefix_len),
                    prefix_len: addr.prefix_len,
                };
                if seen_v6_keys.insert(key.clone()) {
                    let info = LanRouteInfo::docker_lan_with_mac(
                        bridge_ifindex,
                        bridge_name,
                        IpAddr::V6(v6),
                        addr.prefix_len,
                        bridge_mac,
                    );
                    ipv6_routes.push((key, info));
                }
            }
            _ => {}
        }
    }

    (ipv4_routes, ipv6_routes)
}

/// Returns `true` when `bridge_ifindex` / `bridge_name` belongs to a Landscape
/// host/LAN/WAN interface rather than a container-managed bridge, and therefore
/// must NEVER be overwritten or removed by container lifecycle events.
pub fn is_protected_host_bridge(
    bridge_ifindex: u32,
    bridge_name: &str,
    protected_ifaces: &ProtectedHostIfaces,
    ipv4_routes: &HashMap<String, Vec<LanRouteInfo>>,
    ipv6_routes_by_owner: &HashMap<String, HashMap<LanIPv6RouteKey, LanRouteInfo>>,
) -> bool {
    if bridge_name == LANDSCAPE_DEFAULT_LAN_NAME {
        return true;
    }

    match protected_ifaces {
        ProtectedHostIfaces::Unavailable => return true,
        ProtectedHostIfaces::Known(set) => {
            if set.contains(bridge_name) {
                return true;
            }
        }
    }

    for (owner, infos) in ipv4_routes {
        if is_container_bridge_owner(owner) {
            continue;
        }
        if infos.iter().any(|info| info.ifindex == bridge_ifindex || info.iface_name == bridge_name)
        {
            return true;
        }
    }

    if bridge_name != "docker0" {
        for (owner, bucket) in ipv6_routes_by_owner {
            if is_container_bridge_owner(owner) {
                continue;
            }
            if bucket
                .iter()
                .any(|(key, info)| info.ifindex == bridge_ifindex || key.iface_name == bridge_name)
            {
                return true;
            }
        }
    }

    false
}

/// Probe host Netlink for the enrolled container's peer `veth` interface and
/// its `IFLA_MASTER` bridge (plus all IPv4/IPv6 subnets configured on that bridge).
pub async fn probe_peer_veth_netlink(veth_ifindex: u32) -> PeerVethProbe {
    let Some(peer) = get_iface_by_index(veth_ifindex).await else {
        tracing::warn!(veth_ifindex, "enrolled container peer interface not found in netlink");
        return PeerVethProbe::NotFound { ifindex: veth_ifindex };
    };

    if !matches!(peer.dev_kind, DeviceKind::Veth) {
        tracing::debug!(
            veth_ifindex,
            iface = %peer.iface_name,
            dev_kind = ?peer.dev_kind,
            "enrolled container peer interface is not a veth; skipping host bridge/TC attach"
        );
        return PeerVethProbe::NotVeth { ifindex: veth_ifindex };
    }

    let Some(master_ifindex) = peer.controller_id else {
        return PeerVethProbe::Veth { veth_ifindex, master_bridge: None };
    };

    let Some(master) = get_iface_by_index(master_ifindex).await else {
        tracing::debug!(
            veth_ifindex,
            master_ifindex,
            "master interface for container veth not found in netlink"
        );
        return PeerVethProbe::Veth { veth_ifindex, master_bridge: None };
    };

    if !matches!(master.dev_kind, DeviceKind::Bridge) {
        tracing::debug!(
            veth_ifindex,
            master = %master.iface_name,
            dev_kind = ?master.dev_kind,
            "master interface for container veth is not a Linux bridge"
        );
        return PeerVethProbe::Veth { veth_ifindex, master_bridge: None };
    }

    let addrs = addresses_by_iface_id(master.index).await;
    let (ipv4_routes, ipv6_routes) =
        extract_bridge_lan_routes(master.index, &master.iface_name, master.mac, &addrs);

    PeerVethProbe::Veth {
        veth_ifindex,
        master_bridge: Some(BridgeSnapshot {
            ifindex: master.index,
            name: master.iface_name,
            mac: master.mac,
            ipv4_routes,
            ipv6_routes,
        }),
    }
}

/// Resolve a Docker / Podman API network object to its live host Linux bridge
/// snapshot via Netlink, falling back to matching by IPAM gateway/prefix when
/// the runtime API omitted the real bridge name (e.g. Podman `podman0`/`podman1`).
pub async fn resolve_api_network_bridge_netlink(
    network: &LandscapeDockerNetwork,
) -> Option<BridgeSnapshot> {
    if !is_bridge_network_driver(network.driver.as_deref()) {
        return None;
    }

    let mut iface = get_iface_by_name(&network.iface_name)
        .await
        .filter(|dev| matches!(dev.dev_kind, DeviceKind::Bridge));

    if iface.is_none() && (network.ip_info.is_some() || network.ipv6_info.is_some()) {
        let mut host_bridges: Vec<(SysIface, Vec<LandscapeSingleIpInfo>)> = Vec::new();
        for dev in get_all_devices().await {
            if matches!(dev.dev_kind, DeviceKind::Bridge) {
                let addrs = addresses_by_iface_id(dev.index).await;
                host_bridges.push((dev, addrs));
            }
        }
        iface = match_host_bridge_by_ipam(network, &host_bridges).cloned();
    }

    let iface = iface?;
    let addrs = addresses_by_iface_id(iface.index).await;
    let (mut ipv4_routes, mut ipv6_routes) =
        extract_bridge_lan_routes(iface.index, &iface.iface_name, iface.mac, &addrs);

    // Also include API IPAM routes if Netlink returned none for that family
    // (or merge distinct subnets with the live bridge interface name/MAC).
    let mut normalized_net = network.clone();
    normalized_net.iface_name = iface.iface_name.clone();
    if let Some(api_v4) = normalized_net.convert_to_lan_info_with_ifindex(iface.index, iface.mac)
        && !ipv4_routes.iter().any(|existing| existing.is_same_subnet(&api_v4))
    {
        ipv4_routes.push(api_v4);
    }
    if let Some((api_v6_key, api_v6_info)) =
        normalized_net.convert_to_ipv6_lan_info_with_ifindex(iface.index, iface.mac)
        && !ipv6_routes.iter().any(|(existing_key, _)| existing_key == &api_v6_key)
    {
        ipv6_routes.push((api_v6_key, api_v6_info));
    }

    Some(BridgeSnapshot {
        ifindex: iface.index,
        name: iface.iface_name,
        mac: iface.mac,
        ipv4_routes,
        ipv6_routes,
    })
}

struct ManagedBridge {
    network_ids: HashSet<String>,
    containers: HashSet<String>,
}

impl ManagedBridge {
    fn new() -> Self {
        Self {
            network_ids: HashSet::new(),
            containers: HashSet::new(),
        }
    }
}

struct EnrolledContainer {
    veth_ifindex: u32,
    bridge_ifindex: Option<u32>,
    bridge_name: Option<String>,
    ingress_guard: Option<Box<dyn DataplaneGuard>>,
}

/// Reference-counted lifecycle tracker for container-managed bridges and
/// per-container `tc_container_ingress` dataplane guards.
#[derive(Default)]
pub struct ContainerBridgeRegistry {
    bridges: HashMap<String, ManagedBridge>,
    containers: HashMap<String, EnrolledContainer>,
    stop_seq: u64,
    last_stop_seq: HashMap<String, u64>,
}

impl ContainerBridgeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current_stop_seq(&self) -> u64 {
        self.stop_seq
    }

    /// Record a container `stop`/`die` event so any in-flight `unix_link`
    /// registration snapshotted before this sequence number is rejected.
    pub fn record_container_stop(&mut self, container_name: &str) -> u64 {
        self.stop_seq = self.stop_seq.saturating_add(1);
        self.last_stop_seq.insert(container_name.to_string(), self.stop_seq);
        if self.last_stop_seq.len() > MAX_STOP_SEQ_ENTRIES {
            let cutoff = self.stop_seq.saturating_sub(STOP_SEQ_RETAIN_WINDOW);
            self.last_stop_seq.retain(|_, seq| *seq > cutoff);
        }
        self.stop_seq
    }

    pub fn was_stopped_since(&self, container_name: &str, since_seq: u64) -> bool {
        self.last_stop_seq.get(container_name).is_some_and(|&seq| seq > since_seq)
    }

    async fn publish_bridge_routes(&self, bridge: &BridgeSnapshot, route_service: &IpRouteService) {
        let owner = container_bridge_owner(&bridge.name);
        route_service.replace_ipv4_lan_routes_for_owner(&owner, bridge.ipv4_routes.clone()).await;
        route_service.replace_ipv6_lan_routes_for_owner(&owner, bridge.ipv6_routes.clone()).await;
    }

    async fn remove_bridge_routes(&mut self, bridge_name: &str, route_service: &IpRouteService) {
        if self.bridges.remove(bridge_name).is_none() {
            return;
        }
        let owner = container_bridge_owner(bridge_name);
        route_service.remove_ipv4_lan_route(&owner).await;
        route_service.remove_ipv6_lan_route_for_owner(&owner).await;
    }

    /// Register a container bridge discovered from Docker / Podman network API.
    /// Returns `false` if the bridge is a protected host/LAN bridge.
    pub async fn register_api_network(
        &mut self,
        net_id: &str,
        bridge: BridgeSnapshot,
        route_service: &IpRouteService,
        protected_source: &dyn ProtectedHostIfaceSource,
    ) -> bool {
        let protected_ifaces = protected_source.protected_ifaces().await;
        let ipv4_routes = route_service.get_all_ipv4_lan_routes().await;
        let ipv6_routes = route_service.get_all_ipv6_lan_routes_by_owner().await;
        if is_protected_host_bridge(
            bridge.ifindex,
            &bridge.name,
            &protected_ifaces,
            &ipv4_routes,
            &ipv6_routes,
        ) {
            tracing::debug!(
                net_id,
                bridge = %bridge.name,
                ifindex = bridge.ifindex,
                "refusing to manage protected host LAN bridge from container network API"
            );
            return false;
        }

        self.bridges
            .entry(bridge.name.clone())
            .or_insert_with(ManagedBridge::new)
            .network_ids
            .insert(net_id.to_string());
        self.publish_bridge_routes(&bridge, route_service).await;
        true
    }

    /// Release a Docker / Podman network API reference. Bridge routes are only
    /// withdrawn once no API network and no enrolled container references it.
    pub async fn unregister_api_network(
        &mut self,
        net_id: &str,
        route_service: &IpRouteService,
    ) -> Vec<String> {
        let mut to_remove = Vec::new();
        for (bridge_name, managed) in &mut self.bridges {
            if managed.network_ids.remove(net_id)
                && managed.network_ids.is_empty()
                && managed.containers.is_empty()
            {
                to_remove.push(bridge_name.clone());
            }
        }

        for bridge_name in &to_remove {
            self.remove_bridge_routes(bridge_name, route_service).await;
        }
        to_remove
    }

    async fn clear_existing_container(
        &mut self,
        container_name: &str,
        route_service: &IpRouteService,
    ) {
        if let Some(old) = self.containers.remove(container_name) {
            drop(old.ingress_guard);
            if let Some(prev_bridge) = old.bridge_name {
                self.release_container_bridge_ref(
                    &prev_bridge,
                    container_name,
                    route_service,
                    |_| true,
                )
                .await;
            }
        }
    }

    /// Enroll or refresh a Flow-bound container:
    /// 1. Refuses enrollment if the peer interface already vanished (`NotFound`)
    ///    or if `tc_container_ingress` fails to attach (e.g. `-ENODEV`), leaving
    ///    zero leaked bridge references.
    /// 2. Skips both bridge route management and `tc_container_ingress` attach
    ///    when the peer `veth` is enslaved to a protected host LAN bridge.
    /// 3. For container-managed bridges, attaches TC first before committing
    ///    bridge refcounts and atomically diff-syncing IPv4/IPv6 routes.
    pub async fn enroll_container(
        &mut self,
        container_name: &str,
        probe: PeerVethProbe,
        route_service: &IpRouteService,
        dataplane: &dyn ContainerIngressDataplane,
        protected_source: &dyn ProtectedHostIfaceSource,
    ) -> EnrollOutcome {
        let (veth_ifindex, master_bridge) = match probe {
            PeerVethProbe::NotFound { ifindex } => {
                tracing::warn!(
                    container = container_name,
                    ifindex,
                    "peer interface vanished before container enrollment; aborting"
                );
                return EnrollOutcome::Aborted;
            }
            PeerVethProbe::NotVeth { ifindex } => {
                self.clear_existing_container(container_name, route_service).await;
                self.containers.insert(
                    container_name.to_string(),
                    EnrolledContainer {
                        veth_ifindex: ifindex,
                        bridge_ifindex: None,
                        bridge_name: None,
                        ingress_guard: None,
                    },
                );
                return EnrollOutcome::Enrolled;
            }
            PeerVethProbe::Veth { veth_ifindex, master_bridge } => (veth_ifindex, master_bridge),
        };

        let mut target_bridge: Option<BridgeSnapshot> = None;
        let mut master_is_protected = false;
        if let Some(bridge) = master_bridge {
            let protected_ifaces = protected_source.protected_ifaces().await;
            let ipv4_routes = route_service.get_all_ipv4_lan_routes().await;
            let ipv6_routes = route_service.get_all_ipv6_lan_routes_by_owner().await;
            if is_protected_host_bridge(
                bridge.ifindex,
                &bridge.name,
                &protected_ifaces,
                &ipv4_routes,
                &ipv6_routes,
            ) {
                tracing::debug!(
                    container = container_name,
                    bridge = %bridge.name,
                    ifindex = bridge.ifindex,
                    "container veth master is a protected host LAN bridge; skipping bridge route management and TC attach"
                );
                master_is_protected = true;
            } else {
                target_bridge = Some(bridge);
            }
        }

        if master_is_protected {
            self.clear_existing_container(container_name, route_service).await;
            self.containers.insert(
                container_name.to_string(),
                EnrolledContainer {
                    veth_ifindex,
                    bridge_ifindex: None,
                    bridge_name: None,
                    ingress_guard: None,
                },
            );
            return EnrollOutcome::Enrolled;
        }

        let target_bridge_ifindex = target_bridge.as_ref().map(|b| b.ifindex);
        let target_bridge_name = target_bridge.as_ref().map(|b| b.name.clone());

        let reuse_existing_guard = self.containers.get(container_name).is_some_and(|existing| {
            existing.veth_ifindex == veth_ifindex
                && existing.bridge_ifindex == target_bridge_ifindex
                && existing.ingress_guard.is_some()
        });

        if reuse_existing_guard {
            let prev_bridge = {
                let existing = self.containers.get_mut(container_name).expect("checked above");
                let prev = existing.bridge_name.clone();
                existing.bridge_name = target_bridge_name.clone();
                prev
            };

            if let Some(bridge) = &target_bridge {
                self.bridges
                    .entry(bridge.name.clone())
                    .or_insert_with(ManagedBridge::new)
                    .containers
                    .insert(container_name.to_string());
                self.publish_bridge_routes(bridge, route_service).await;
            }

            if let Some(prev) = prev_bridge
                && Some(&prev) != target_bridge_name.as_ref()
            {
                self.release_container_bridge_ref(&prev, container_name, route_service, |_| true)
                    .await;
            }
            return EnrollOutcome::Enrolled;
        }

        // If the kernel reused the exact same veth ifindex with a different
        // bridge ifindex, detach the old guard first so dropping it afterwards
        // cannot detach the freshly installed TC filter at the same priority.
        if self.containers.get(container_name).is_some_and(|old| old.veth_ifindex == veth_ifindex) {
            self.clear_existing_container(container_name, route_service).await;
        }

        // Attach TC BEFORE mutating bridge refcounts or publishing routes so an
        // -ENODEV / attach error leaves zero leaked bridge references.
        let ingress_guard = match dataplane
            .install_tc_container_ingress(veth_ifindex, target_bridge_ifindex.unwrap_or(0))
        {
            Ok(guard) => {
                tracing::info!(
                    container = container_name,
                    veth_ifindex,
                    bridge_ifindex = target_bridge_ifindex.unwrap_or(0),
                    "attached tc_container_ingress on container peer veth"
                );
                guard
            }
            Err(e) => {
                tracing::warn!(
                    container = container_name,
                    veth_ifindex,
                    "failed to attach tc_container_ingress on container peer veth; aborting enrollment: {e}"
                );
                return EnrollOutcome::Aborted;
            }
        };

        if let Some(bridge) = &target_bridge {
            self.bridges
                .entry(bridge.name.clone())
                .or_insert_with(ManagedBridge::new)
                .containers
                .insert(container_name.to_string());
            self.publish_bridge_routes(bridge, route_service).await;
        }

        let old = self.containers.insert(
            container_name.to_string(),
            EnrolledContainer {
                veth_ifindex,
                bridge_ifindex: target_bridge_ifindex,
                bridge_name: target_bridge_name.clone(),
                ingress_guard: Some(ingress_guard),
            },
        );

        if let Some(old_enrolled) = old {
            drop(old_enrolled.ingress_guard);
            if let Some(prev_bridge) = old_enrolled.bridge_name
                && Some(&prev_bridge) != target_bridge_name.as_ref()
            {
                self.release_container_bridge_ref(
                    &prev_bridge,
                    container_name,
                    route_service,
                    |_| true,
                )
                .await;
            }
        }

        EnrollOutcome::Enrolled
    }

    async fn release_container_bridge_ref<F>(
        &mut self,
        bridge_name: &str,
        container_name: &str,
        route_service: &IpRouteService,
        bridge_still_exists: F,
    ) where
        F: FnOnce(&str) -> bool,
    {
        let should_remove = if let Some(managed) = self.bridges.get_mut(bridge_name) {
            managed.containers.remove(container_name);
            managed.containers.is_empty()
                && (managed.network_ids.is_empty() || !bridge_still_exists(bridge_name))
        } else {
            false
        };

        if should_remove {
            self.remove_bridge_routes(bridge_name, route_service).await;
        }
    }

    /// Unenroll a stopped/dead container: detaches its `tc_container_ingress`
    /// guard and releases its shared-bridge reference.
    ///
    /// Shared bridge routes remain active while any other enrolled container
    /// still uses the bridge, or while an API network still references an
    /// existing host bridge. When netavark destroys a Podman bridge after the
    /// last container stops (`bridge_still_exists` returns `false`), stale
    /// routes referencing the deleted `ifindex` are cleaned up immediately.
    pub async fn unenroll_container<F>(
        &mut self,
        container_name: &str,
        route_service: &IpRouteService,
        bridge_still_exists: F,
    ) where
        F: FnOnce(&str) -> bool,
    {
        let Some(enrolled) = self.containers.remove(container_name) else {
            return;
        };
        drop(enrolled.ingress_guard);

        if let Some(bridge_name) = enrolled.bridge_name {
            self.release_container_bridge_ref(
                &bridge_name,
                container_name,
                route_service,
                bridge_still_exists,
            )
            .await;
        }
    }

    /// Tear down all enrolled container ingress guards (called when the Docker
    /// service stops or restarts) and clean up Netlink-only container bridges.
    pub async fn clear_enrolled_containers(&mut self, route_service: &IpRouteService) {
        let drained: Vec<(String, EnrolledContainer)> = self.containers.drain().collect();
        let mut candidate_bridges: HashSet<String> = HashSet::new();

        for (container_name, enrolled) in drained {
            drop(enrolled.ingress_guard);
            if let Some(bridge_name) = enrolled.bridge_name {
                if let Some(managed) = self.bridges.get_mut(&bridge_name) {
                    managed.containers.remove(&container_name);
                }
                candidate_bridges.insert(bridge_name);
            }
        }

        let to_remove: Vec<String> = candidate_bridges
            .into_iter()
            .filter(|name| {
                self.bridges
                    .get(name)
                    .is_some_and(|m| m.containers.is_empty() && m.network_ids.is_empty())
            })
            .collect();

        for bridge_name in to_remove {
            self.remove_bridge_routes(&bridge_name, route_service).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn enrolled_container_count(&self) -> usize {
        self.containers.len()
    }

    #[cfg(test)]
    pub(crate) fn managed_bridge_names(&self) -> HashSet<String> {
        self.bridges.keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use landscape_common::route::{
        LanRouteMode, RouteTargetInfo,
        dataplane::{PublishError, PublishOutcome, RouteTableDataplane, WanTargetBatch},
    };

    use super::*;

    struct CountingGuard {
        active: Arc<AtomicUsize>,
    }

    impl DataplaneGuard for CountingGuard {}

    impl Drop for CountingGuard {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct RecordingContainerIngressDataplane {
        installs: Mutex<Vec<(u32, u32)>>,
        active_guards: Arc<AtomicUsize>,
    }

    impl RecordingContainerIngressDataplane {
        fn installs(&self) -> Vec<(u32, u32)> {
            self.installs.lock().unwrap().clone()
        }

        fn active_guards(&self) -> usize {
            self.active_guards.load(Ordering::SeqCst)
        }
    }

    impl ContainerIngressDataplane for RecordingContainerIngressDataplane {
        fn install_tc_container_ingress(
            &self,
            veth_ifindex: u32,
            bridge_ifindex: u32,
        ) -> Result<Box<dyn DataplaneGuard>, String> {
            self.installs.lock().unwrap().push((veth_ifindex, bridge_ifindex));
            self.active_guards.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(CountingGuard { active: self.active_guards.clone() }))
        }
    }

    #[derive(Default)]
    struct FailingContainerIngressDataplane {
        attempts: Mutex<Vec<(u32, u32)>>,
    }

    impl ContainerIngressDataplane for FailingContainerIngressDataplane {
        fn install_tc_container_ingress(
            &self,
            veth_ifindex: u32,
            bridge_ifindex: u32,
        ) -> Result<Box<dyn DataplaneGuard>, String> {
            self.attempts.lock().unwrap().push((veth_ifindex, bridge_ifindex));
            Err("tc hook create failed: No such device (os error 19)".to_string())
        }
    }

    #[derive(Default)]
    struct RecordingRouteDataplane {
        added: Mutex<Vec<LanRouteInfo>>,
        deleted: Mutex<Vec<LanRouteInfo>>,
    }

    #[async_trait::async_trait]
    impl RouteTableDataplane for RecordingRouteDataplane {
        fn add_lan_route(&self, info: LanRouteInfo) {
            self.added.lock().unwrap().push(info);
        }

        fn del_lan_route(&self, info: LanRouteInfo) {
            self.deleted.lock().unwrap().push(info);
        }

        async fn replace_wan_targets(
            &self,
            _batch: &WanTargetBatch,
        ) -> Result<PublishOutcome, PublishError> {
            Ok(PublishOutcome::Unchanged)
        }

        async fn sync_kernel_default_ipv4(&self, _nexthops: &[RouteTargetInfo]) -> bool {
            true
        }

        async fn sync_kernel_default_ipv6(&self, _nexthops: &[RouteTargetInfo]) -> bool {
            true
        }

        fn invalidate_lan_cache(&self) {}
    }

    fn single_ip(ifindex: u32, ip: &str, prefix_len: u8) -> LandscapeSingleIpInfo {
        LandscapeSingleIpInfo {
            address: ip.parse().unwrap(),
            is_permanent: true,
            prefix_len,
            ifindex,
        }
    }

    fn podman0_snapshot(ifindex: u32) -> BridgeSnapshot {
        let mac = Some(MacAddr(0x02, 0x42, 0x0a, 0x59, 0x00, 0x01));
        let addrs = vec![single_ip(ifindex, "10.89.0.1", 24), single_ip(ifindex, "fd00:89::1", 64)];
        let (ipv4_routes, ipv6_routes) = extract_bridge_lan_routes(ifindex, "podman0", mac, &addrs);
        BridgeSnapshot {
            ifindex,
            name: "podman0".to_string(),
            mac,
            ipv4_routes,
            ipv6_routes,
        }
    }

    #[test]
    fn extract_bridge_lan_routes_filters_special_addrs_and_deduplicates_dual_stack() {
        let mac = Some(MacAddr(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff));
        let addrs = vec![
            single_ip(12, "10.89.0.1", 24),
            single_ip(12, "10.89.0.254", 24), // duplicate subnet
            single_ip(12, "127.0.0.1", 8),
            single_ip(12, "169.254.10.1", 16),
            single_ip(12, "0.0.0.0", 24),
            single_ip(12, "224.0.0.1", 24),
            single_ip(12, "fd00:89::1", 64),
            single_ip(12, "fd00:89::2", 64), // duplicate v6 subnet
            single_ip(12, "fe80::1", 64),
            single_ip(12, "::1", 128),
            single_ip(12, "ff02::1", 8),
        ];

        let (v4, v6) = extract_bridge_lan_routes(12, "podman0", mac, &addrs);
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].ifindex, 12);
        assert_eq!(v4[0].iface_name, "podman0");
        assert_eq!(v4[0].iface_ip, IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)));
        assert_eq!(v4[0].prefix, 24);
        assert_eq!(v4[0].mac, mac);

        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].0.iface_name, "podman0");
        assert_eq!(v6[0].0.subnet, "fd00:89::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6[0].0.prefix_len, 64);
        assert_eq!(v6[0].1.iface_ip, IpAddr::V6("fd00:89::1".parse().unwrap()));
        assert_eq!(v6[0].1.mac, mac);
    }

    #[tokio::test]
    async fn protected_host_lan_bridge_is_never_overwritten_or_deleted() {
        let route_dp = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(route_dp.clone());
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        // Main LAN bridge br0 (custom name, non-default) registered by DHCPv4 + LanIPv6
        let br0_v4 = LanRouteInfo {
            ifindex: 6,
            iface_name: "br0".to_string(),
            iface_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1)),
            mac: Some(MacAddr(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)),
            prefix: 24,
            mode: LanRouteMode::Reachable,
        };
        let br0_v6_key = LanIPv6RouteKey {
            iface_name: "br0".to_string(),
            subnet: "2001:db8:10::".parse().unwrap(),
            prefix_len: 64,
        };
        let br0_v6 = LanRouteInfo {
            ifindex: 6,
            iface_name: "br0".to_string(),
            iface_ip: IpAddr::V6("2001:db8:10::1".parse().unwrap()),
            mac: Some(MacAddr(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)),
            prefix: 64,
            mode: LanRouteMode::Reachable,
        };
        route_service.insert_ipv4_lan_route("br0", br0_v4.clone()).await;
        route_service.insert_ipv6_lan_route(br0_v6_key.clone(), br0_v6.clone()).await;

        let br0_snapshot = BridgeSnapshot {
            ifindex: 6,
            name: "br0".to_string(),
            mac: br0_v4.mac,
            ipv4_routes: vec![br0_v4.clone()],
            ipv6_routes: vec![(br0_v6_key.clone(), br0_v6.clone())],
        };
        let br_lan_snapshot = BridgeSnapshot {
            ifindex: 5,
            name: LANDSCAPE_DEFAULT_LAN_NAME.to_string(),
            mac: None,
            ipv4_routes: vec![LanRouteInfo::docker_lan(
                5,
                LANDSCAPE_DEFAULT_LAN_NAME,
                IpAddr::V4(Ipv4Addr::new(192, 168, 5, 1)),
                24,
            )],
            ipv6_routes: vec![],
        };

        assert!(
            !registry
                .register_api_network("net-br0", br0_snapshot.clone(), &route_service, &protected)
                .await
        );
        assert!(
            !registry
                .register_api_network("net-brlan", br_lan_snapshot, &route_service, &protected)
                .await
        );
        assert!(registry.managed_bridge_names().is_empty());

        // Container veth enslaved to protected br0: skips BOTH bridge adoption and TC attach
        let outcome = registry
            .enroll_container(
                "attached-to-br0",
                PeerVethProbe::Veth {
                    veth_ifindex: 30,
                    master_bridge: Some(br0_snapshot),
                },
                &route_service,
                &ingress_dp,
                &protected,
            )
            .await;
        assert_eq!(outcome, EnrollOutcome::Enrolled);
        assert!(registry.managed_bridge_names().is_empty());
        assert!(ingress_dp.installs().is_empty());

        registry.unenroll_container("attached-to-br0", &route_service, |_| false).await;
        assert_eq!(ingress_dp.active_guards(), 0);
        // Protected br0 routes MUST remain intact and never deleted!
        assert_eq!(route_service.get_all_ipv4_lan_routes().await.get("br0"), Some(&vec![br0_v4]));
        assert_eq!(route_service.get_all_ipv6_lan_routes().await.get(&br0_v6_key), Some(&br0_v6));
        assert!(route_dp.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn custom_host_bridge_without_dhcpv4_is_protected_by_db_and_preserves_late_ipv6() {
        use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        db.iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".to_string(), Some(IfaceZoneType::Lan)))
            .await
            .unwrap();
        let db_source = DbProtectedHostIfaceSource::new(db);

        let route_dp = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(route_dp.clone());
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let mut registry = ContainerBridgeRegistry::new();

        // Boot window: DHCPv4 is disabled and LanIPv6 PD has not arrived yet,
        // so IpRouteService has ZERO routes for `br0`.
        let br0_addrs = vec![single_ip(6, "192.168.10.1", 24), single_ip(6, "2001:db8:10::1", 64)];
        let (v4, v6) = extract_bridge_lan_routes(6, "br0", None, &br0_addrs);
        let br0_snapshot = BridgeSnapshot {
            ifindex: 6,
            name: "br0".to_string(),
            mac: None,
            ipv4_routes: v4,
            ipv6_routes: v6,
        };

        assert!(
            !registry
                .register_api_network("net-br0", br0_snapshot.clone(), &route_service, &db_source)
                .await
        );
        let outcome = registry
            .enroll_container(
                "c-on-br0",
                PeerVethProbe::Veth {
                    veth_ifindex: 31,
                    master_bridge: Some(br0_snapshot),
                },
                &route_service,
                &ingress_dp,
                &db_source,
            )
            .await;
        assert_eq!(outcome, EnrollOutcome::Enrolled);
        assert!(registry.managed_bridge_names().is_empty());
        assert!(ingress_dp.installs().is_empty());

        // Later LanIPv6Service publishes a PD route on br0; stopping the container
        // must never touch or delete br0's active IPv6 LAN route.
        let br0_v6_key = LanIPv6RouteKey {
            iface_name: "br0".to_string(),
            subnet: "2001:db8:10::".parse().unwrap(),
            prefix_len: 64,
        };
        let br0_v6 = LanRouteInfo {
            ifindex: 6,
            iface_name: "br0".to_string(),
            iface_ip: IpAddr::V6("2001:db8:10::1".parse().unwrap()),
            mac: Some(MacAddr(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)),
            prefix: 64,
            mode: LanRouteMode::Reachable,
        };
        route_service.insert_ipv6_lan_route(br0_v6_key.clone(), br0_v6.clone()).await;

        registry.unenroll_container("c-on-br0", &route_service, |_| false).await;
        assert_eq!(route_service.get_all_ipv6_lan_routes().await.get(&br0_v6_key), Some(&br0_v6));
        assert!(route_dp.deleted.lock().unwrap().is_empty());

        // DB failure must fail closed and refuse adopting even a container-named bridge.
        let unavailable = StaticProtectedHostIfaceSource::unavailable();
        assert!(
            !registry
                .register_api_network(
                    "net-podman",
                    podman0_snapshot(12),
                    &route_service,
                    &unavailable
                )
                .await
        );
        assert!(registry.managed_bridge_names().is_empty());
    }

    #[tokio::test]
    async fn docker0_with_lan_ipv6_remains_eligible_while_system_ipv6_is_isolated() {
        use landscape_common::domain::lan::ipv6::config::LanIPv6ServiceConfigV2;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let lan_v6_cfg: LanIPv6ServiceConfigV2 = serde_json::from_value(serde_json::json!({
            "iface_name": "docker0",
            "enable": true,
            "config": {}
        }))
        .unwrap();
        db.lan_ipv6_v2_service_store().upsert(lan_v6_cfg).await.unwrap();
        let db_source = DbProtectedHostIfaceSource::new(db);

        let route_dp = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(route_dp.clone());
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let mut registry = ContainerBridgeRegistry::new();

        // System LanIPv6Service publishes a PD route on docker0.
        let sys_v6_key = LanIPv6RouteKey {
            iface_name: "docker0".to_string(),
            subnet: "2001:db8:d0::".parse().unwrap(),
            prefix_len: 64,
        };
        let sys_v6 = LanRouteInfo {
            ifindex: 8,
            iface_name: "docker0".to_string(),
            iface_ip: IpAddr::V6("2001:db8:d0::1".parse().unwrap()),
            mac: Some(MacAddr(0x02, 0x42, 0xac, 0x11, 0x00, 0x01)),
            prefix: 64,
            mode: LanRouteMode::Reachable,
        };
        route_service.insert_ipv6_lan_route(sys_v6_key.clone(), sys_v6.clone()).await;

        let docker0_addrs =
            vec![single_ip(8, "172.17.0.1", 16), single_ip(8, "2001:db8:d0::1", 64)];
        let (v4, v6) = extract_bridge_lan_routes(8, "docker0", sys_v6.mac, &docker0_addrs);
        let docker0_snapshot = BridgeSnapshot {
            ifindex: 8,
            name: "docker0".to_string(),
            mac: sys_v6.mac,
            ipv4_routes: v4,
            ipv6_routes: v6,
        };

        // Flow container on docker0 still gets IPv4 bridge route + tc_container_ingress.
        let outcome = registry
            .enroll_container(
                "docker-proxy",
                PeerVethProbe::Veth {
                    veth_ifindex: 40,
                    master_bridge: Some(docker0_snapshot),
                },
                &route_service,
                &ingress_dp,
                &db_source,
            )
            .await;
        assert_eq!(outcome, EnrollOutcome::Enrolled);
        assert_eq!(ingress_dp.installs(), vec![(40, 8)]);
        assert!(
            route_service
                .get_all_ipv4_lan_routes()
                .await
                .contains_key(&container_bridge_owner("docker0"))
        );

        // Stopping the container cleans up docker0's container IPv4 route but NEVER
        // deletes LanIPv6Service's active IPv6 route on docker0!
        registry.unenroll_container("docker-proxy", &route_service, |_| false).await;
        assert_eq!(route_service.get_all_ipv6_lan_routes().await.get(&sys_v6_key), Some(&sys_v6));
        assert!(
            !route_dp
                .deleted
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.iface_ip == sys_v6.iface_ip && r.prefix == 64)
        );
    }

    #[tokio::test]
    async fn netlink_master_fallback_registers_podman_dual_stack_and_attaches_tc() {
        let route_dp = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(route_dp);
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        let outcome = registry
            .enroll_container(
                "sing-box",
                PeerVethProbe::Veth {
                    veth_ifindex: 15,
                    master_bridge: Some(podman0_snapshot(12)),
                },
                &route_service,
                &ingress_dp,
                &protected,
            )
            .await;
        assert_eq!(outcome, EnrollOutcome::Enrolled);

        assert_eq!(registry.enrolled_container_count(), 1);
        assert!(registry.managed_bridge_names().contains("podman0"));
        assert_eq!(ingress_dp.installs(), vec![(15, 12)]);
        assert_eq!(ingress_dp.active_guards(), 1);

        let v4 = route_service.get_all_ipv4_lan_routes().await;
        let owner = container_bridge_owner("podman0");
        assert_eq!(v4.get(&owner).map(Vec::len), Some(1));
        assert_eq!(v4[&owner][0].ifindex, 12);
        assert_eq!(v4[&owner][0].iface_ip, IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)));

        let v6 = route_service.get_all_ipv6_lan_routes().await;
        let v6_key = LanIPv6RouteKey {
            iface_name: "podman0".to_string(),
            subnet: "fd00:89::".parse().unwrap(),
            prefix_len: 64,
        };
        assert_eq!(v6.get(&v6_key).map(|r| r.ifindex), Some(12));
    }

    #[tokio::test]
    async fn periodic_reenroll_is_idempotent_and_veth_change_reattaches_without_dropping_bridge() {
        let route_dp = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(route_dp.clone());
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        let probe1 = PeerVethProbe::Veth {
            veth_ifindex: 15,
            master_bridge: Some(podman0_snapshot(12)),
        };
        assert_eq!(
            registry
                .enroll_container(
                    "sing-box",
                    probe1.clone(),
                    &route_service,
                    &ingress_dp,
                    &protected
                )
                .await,
            EnrollOutcome::Enrolled
        );
        // 60s heartbeat re-enrollment with identical veth & bridge
        assert_eq!(
            registry
                .enroll_container("sing-box", probe1, &route_service, &ingress_dp, &protected)
                .await,
            EnrollOutcome::Enrolled
        );
        assert_eq!(ingress_dp.installs(), vec![(15, 12)]);
        assert_eq!(ingress_dp.active_guards(), 1);

        // Container restarted with a fresh peer veth on the same podman0 bridge
        let probe2 = PeerVethProbe::Veth {
            veth_ifindex: 22,
            master_bridge: Some(podman0_snapshot(12)),
        };
        assert_eq!(
            registry
                .enroll_container("sing-box", probe2, &route_service, &ingress_dp, &protected)
                .await,
            EnrollOutcome::Enrolled
        );
        assert_eq!(ingress_dp.installs(), vec![(15, 12), (22, 12)]);
        assert_eq!(ingress_dp.active_guards(), 1);
        assert!(route_dp.deleted.lock().unwrap().is_empty());
        assert!(
            route_service
                .get_all_ipv4_lan_routes()
                .await
                .contains_key(&container_bridge_owner("podman0"))
        );
    }

    #[tokio::test]
    async fn tc_attach_failure_and_vanished_veth_abort_without_leaking_bridge_refcount() {
        let route_service = IpRouteService::new(Arc::new(RecordingRouteDataplane::default()));
        let failing_dp = FailingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        // Vanished peer interface detected during Netlink probe -> Aborted, zero mutations.
        assert_eq!(
            registry
                .enroll_container(
                    "ephemeral-gone",
                    PeerVethProbe::NotFound { ifindex: 99 },
                    &route_service,
                    &failing_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Aborted
        );
        assert_eq!(registry.enrolled_container_count(), 0);
        assert!(registry.managed_bridge_names().is_empty());
        assert!(failing_dp.attempts.lock().unwrap().is_empty());

        // Peer veth disappeared right before TC attach (-ENODEV) -> Aborted,
        // ZERO leaked bridge refcount and ZERO leaked LAN routes!
        assert_eq!(
            registry
                .enroll_container(
                    "ephemeral-enodev",
                    PeerVethProbe::Veth {
                        veth_ifindex: 100,
                        master_bridge: Some(podman0_snapshot(12)),
                    },
                    &route_service,
                    &failing_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Aborted
        );
        assert_eq!(failing_dp.attempts.lock().unwrap().as_slice(), &[(100, 12)]);
        assert_eq!(registry.enrolled_container_count(), 0);
        assert!(registry.managed_bridge_names().is_empty());
        assert!(route_service.get_all_ipv4_lan_routes().await.is_empty());
        assert!(route_service.get_all_ipv6_lan_routes().await.is_empty());
    }

    #[tokio::test]
    async fn hot_subnet_change_on_managed_bridge_withdraws_stale_ipv4_and_ipv6_routes() {
        let route_dp = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(route_dp.clone());
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        assert_eq!(
            registry
                .enroll_container(
                    "sing-box",
                    PeerVethProbe::Veth {
                        veth_ifindex: 15,
                        master_bridge: Some(podman0_snapshot(12)),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );

        // Bridge subnet hot-changed on next heartbeat while veth/bridge ifindex stayed live
        let new_mac = Some(MacAddr(0x02, 0x42, 0x0a, 0x59, 0x09, 0x01));
        let new_addrs = vec![single_ip(12, "10.89.9.1", 24), single_ip(12, "fd00:99::1", 64)];
        let (new_v4, new_v6) = extract_bridge_lan_routes(12, "podman0", new_mac, &new_addrs);
        let new_snapshot = BridgeSnapshot {
            ifindex: 12,
            name: "podman0".to_string(),
            mac: new_mac,
            ipv4_routes: new_v4,
            ipv6_routes: new_v6,
        };

        assert_eq!(
            registry
                .enroll_container(
                    "sing-box",
                    PeerVethProbe::Veth {
                        veth_ifindex: 15,
                        master_bridge: Some(new_snapshot),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );

        let v4 = route_service.get_all_ipv4_lan_routes().await;
        let owner = container_bridge_owner("podman0");
        assert_eq!(v4[&owner].len(), 1);
        assert_eq!(v4[&owner][0].iface_ip, IpAddr::V4(Ipv4Addr::new(10, 89, 9, 1)));

        let v6 = route_service.get_all_ipv6_lan_routes().await;
        assert_eq!(v6.len(), 1);
        let new_v6_key = LanIPv6RouteKey {
            iface_name: "podman0".to_string(),
            subnet: "fd00:99::".parse().unwrap(),
            prefix_len: 64,
        };
        assert!(v6.contains_key(&new_v6_key));
        assert_eq!(route_dp.deleted.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn shared_bridge_refcount_survives_partial_stop_and_cleans_up_when_last_exits() {
        let route_service = IpRouteService::new(Arc::new(RecordingRouteDataplane::default()));
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        assert_eq!(
            registry
                .enroll_container(
                    "sing-box-a",
                    PeerVethProbe::Veth {
                        veth_ifindex: 15,
                        master_bridge: Some(podman0_snapshot(12)),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );
        assert_eq!(
            registry
                .enroll_container(
                    "sing-box-b",
                    PeerVethProbe::Veth {
                        veth_ifindex: 16,
                        master_bridge: Some(podman0_snapshot(12)),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );
        assert_eq!(ingress_dp.active_guards(), 2);

        // Stop first container: podman0 routes MUST remain active for sing-box-b
        registry.unenroll_container("sing-box-a", &route_service, |_| true).await;
        assert_eq!(ingress_dp.active_guards(), 1);
        assert!(
            route_service
                .get_all_ipv4_lan_routes()
                .await
                .contains_key(&container_bridge_owner("podman0"))
        );
        assert_eq!(route_service.get_all_ipv6_lan_routes().await.len(), 1);

        // Stop last container (no API ref): podman0 routes cleanly withdrawn
        registry.unenroll_container("sing-box-b", &route_service, |_| true).await;
        assert_eq!(ingress_dp.active_guards(), 0);
        assert!(route_service.get_all_ipv4_lan_routes().await.is_empty());
        assert!(route_service.get_all_ipv6_lan_routes().await.is_empty());
        assert!(registry.managed_bridge_names().is_empty());
    }

    #[tokio::test]
    async fn api_and_container_refs_coordinate_and_handle_netavark_bridge_teardown() {
        let route_service = IpRouteService::new(Arc::new(RecordingRouteDataplane::default()));
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        // Case A: persistent bridge (docker0 style) stays alive after container stops until network destroy
        assert!(
            registry
                .register_api_network("net-1", podman0_snapshot(12), &route_service, &protected)
                .await
        );
        assert_eq!(
            registry
                .enroll_container(
                    "c1",
                    PeerVethProbe::Veth {
                        veth_ifindex: 15,
                        master_bridge: Some(podman0_snapshot(12)),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );
        registry.unenroll_container("c1", &route_service, |_| true).await;
        assert!(
            route_service
                .get_all_ipv4_lan_routes()
                .await
                .contains_key(&container_bridge_owner("podman0"))
        );
        let removed = registry.unregister_api_network("net-1", &route_service).await;
        assert_eq!(removed, vec!["podman0".to_string()]);
        assert!(route_service.get_all_ipv4_lan_routes().await.is_empty());

        // Case B: netavark destroys podman0 when last container exits (bridge_still_exists = false)
        assert!(
            registry
                .register_api_network("net-2", podman0_snapshot(18), &route_service, &protected)
                .await
        );
        assert_eq!(
            registry
                .enroll_container(
                    "c2",
                    PeerVethProbe::Veth {
                        veth_ifindex: 25,
                        master_bridge: Some(podman0_snapshot(18)),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );
        registry.unenroll_container("c2", &route_service, |_| false).await;
        assert!(route_service.get_all_ipv4_lan_routes().await.is_empty());
        assert!(route_service.get_all_ipv6_lan_routes().await.is_empty());
    }

    #[tokio::test]
    async fn non_veth_peer_skips_tc_attach_and_clear_enrolled_drops_all_guards() {
        let route_service = IpRouteService::new(Arc::new(RecordingRouteDataplane::default()));
        let ingress_dp = RecordingContainerIngressDataplane::default();
        let protected = StaticProtectedHostIfaceSource::empty();
        let mut registry = ContainerBridgeRegistry::new();

        // macvlan/ipvlan container reports parent NIC (not a veth) -> must NOT attach TC
        assert_eq!(
            registry
                .enroll_container(
                    "macvlan-box",
                    PeerVethProbe::NotVeth { ifindex: 4 },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );
        assert!(ingress_dp.installs().is_empty());
        assert_eq!(ingress_dp.active_guards(), 0);

        // Mix of API-backed bridge and Netlink-only bridge
        let docker0_addrs = vec![single_ip(8, "172.17.0.1", 16)];
        let (d_v4, d_v6) = extract_bridge_lan_routes(8, "docker0", None, &docker0_addrs);
        assert!(
            registry
                .register_api_network(
                    "docker-default",
                    BridgeSnapshot {
                        ifindex: 8,
                        name: "docker0".to_string(),
                        mac: None,
                        ipv4_routes: d_v4,
                        ipv6_routes: d_v6,
                    },
                    &route_service,
                    &protected,
                )
                .await
        );
        assert_eq!(
            registry
                .enroll_container(
                    "podman-box",
                    PeerVethProbe::Veth {
                        veth_ifindex: 15,
                        master_bridge: Some(podman0_snapshot(12)),
                    },
                    &route_service,
                    &ingress_dp,
                    &protected,
                )
                .await,
            EnrollOutcome::Enrolled
        );
        assert_eq!(ingress_dp.active_guards(), 1);

        registry.clear_enrolled_containers(&route_service).await;
        assert_eq!(ingress_dp.active_guards(), 0);
        assert_eq!(registry.enrolled_container_count(), 0);
        // Netlink-only podman0 removed, API-backed docker0 retained
        let v4 = route_service.get_all_ipv4_lan_routes().await;
        assert!(!v4.contains_key(&container_bridge_owner("podman0")));
        assert!(v4.contains_key(&container_bridge_owner("docker0")));
    }
}
