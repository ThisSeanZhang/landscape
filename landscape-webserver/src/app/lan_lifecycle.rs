//! Serialize topology edits, link recovery and LAN services.
//! DB writes commit first. A failed kernel update is retried from a fresh
//! snapshot, including any service restarts left pending by a partial apply.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use landscape::lan_service::lan_network_service::LanMemberManager;
use landscape::netlink::lan_switch::{self, LanSwitchState, SwitchLink, SwitchUpdate};
use landscape::sys_service::route::IpRouteService;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::{LanNetworkConfig, error::LanNetworkConfigError};
use landscape_common::domain::lan::route::StaticRouteConfig;
use landscape_common::event::hub::IfaceEventReader;
use landscape_common::net::MacAddr;
use landscape_common::route::{LanIPv6RouteKey, LanRouteInfo};
use landscape_common::service::controller::ConfigStoreServiceController;
use landscape_ebpf::runtime::EbpfRuntime;
use tokio::sync::{Mutex, broadcast::error::RecvError, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::LandscapeApp;

pub(crate) struct LanLifecycle {
    rt: Arc<EbpfRuntime>,
    mac: MacAddr,
    route_service: IpRouteService,
    pub state: Mutex<Applied>,
    stop: watch::Sender<bool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
pub(crate) struct Applied {
    // Service keys stay stable when a VID, MAC or kernel ifindex changes.
    active: BTreeMap<Uuid, (String, SwitchLink)>,
    routed: BTreeSet<u32>,
    routes: BTreeMap<Uuid, LanRouteInfo>,
    pub(crate) members: LanMemberManager,
    pub missing_ifaces: BTreeSet<String>,
    pub pending: bool,
}

impl Applied {
    fn retiring(
        &self,
        networks: &[LanNetworkConfig],
        current: Option<&LanSwitchState>,
        mac: MacAddr,
    ) -> Vec<(Uuid, String)> {
        self.active
            .iter()
            .filter_map(|(&id, (name, link))| {
                let keep = networks.iter().find(|n| n.id == id).is_some_and(|network| {
                    name == &network.iface_name()
                        && current.and_then(|s| s.gateway(network)) == Some(link)
                        && current.is_some_and(|s| s.gateway_mac_matches(network, mac))
                });
                (!keep).then(|| (id, name.clone()))
            })
            .collect()
    }

    async fn sync_routes(
        &mut self,
        rt: &Arc<EbpfRuntime>,
        service: &IpRouteService,
        networks: &[LanNetworkConfig],
        routes: Vec<StaticRouteConfig>,
    ) {
        let mut desired = BTreeMap::new();
        let mut routed = BTreeSet::new();
        for network in networks.iter().filter(|n| n.enable_routing) {
            let Some((name, link)) = self.active.get(&network.id) else { continue };
            routed.insert(link.index);
            for route in routes.iter().filter(|r| r.enable && r.lan_network_id == Some(network.id))
            {
                desired.insert(
                    route.id,
                    route.to_lan_info(
                        link.index,
                        network.vid().unwrap_or_default(),
                        name,
                        Some(link.mac),
                    ),
                );
            }
        }
        let dataplane = rt.clone().lan_route();
        for &index in self.routed.difference(&routed) {
            dataplane.del_redirect_able(index);
        }
        for &index in routed.difference(&self.routed) {
            dataplane.set_redirect_able(index, false);
        }
        self.routed = routed;
        for (id, old) in &self.routes {
            if desired.get(id) != Some(old) {
                let key = format!("static-{id}");
                if old.iface_ip.is_ipv4() {
                    service.remove_ipv4_lan_route(&key).await;
                } else {
                    service.remove_ipv6_lan_route(&key).await;
                }
            }
        }
        for (id, info) in &desired {
            if self.routes.get(id) == Some(info) {
                continue;
            }
            let key = format!("static-{id}");
            match info.iface_ip {
                std::net::IpAddr::V4(_) => service.insert_ipv4_lan_route(&key, info.clone()).await,
                std::net::IpAddr::V6(subnet) => {
                    service
                        .insert_ipv6_lan_route(
                            LanIPv6RouteKey { iface_name: key, subnet, prefix_len: info.prefix },
                            info.clone(),
                        )
                        .await
                }
            }
        }
        self.routes = desired;
    }

    pub fn forget(&mut self, id: Uuid) {
        self.active.remove(&id);
    }
}

impl LanLifecycle {
    pub async fn new(
        rt: Arc<EbpfRuntime>,
        mac: MacAddr,
        networks: Vec<LanNetworkConfig>,
        routes: Vec<StaticRouteConfig>,
        route_service: IpRouteService,
        initial: Option<SwitchUpdate>,
    ) -> Self {
        let mut state = Applied::default();
        if let Some(update) = initial {
            state.missing_ifaces = update.missing_ifaces;
            for network in &networks {
                if let Some(link) = update.state.gateway(network) {
                    state.active.insert(network.id, (network.iface_name(), link.clone()));
                }
            }
            state.sync_routes(&rt, &route_service, &networks, routes).await;
            if let Err(error) = state.members.reconcile(&rt, &update.state, &networks) {
                tracing::error!(%error,"initial LAN ingress setup pending retry");
                state.pending = true;
            }
        }
        let (stop, _) = watch::channel(false);
        Self {
            rt,
            route_service,
            mac,
            state: Mutex::new(state),
            stop,
            worker: Mutex::new(None),
        }
    }

    pub async fn shutdown(&self) {
        self.stop.send_replace(true);
        if let Some(worker) = self.worker.lock().await.take() {
            let _ = worker.await;
        }
        let mut state = self.state.lock().await;
        state.members.clear();
        state.sync_routes(&self.rt, &self.route_service, &[], vec![]).await;
    }
}

impl LandscapeApp {
    pub(crate) async fn start_lan_observer(&self, mut events: IfaceEventReader) {
        let app = self.clone();
        let lifecycle = &self.managed.lan_lifecycle;
        let mut stop = lifecycle.stop.subscribe();
        let task = spawn_task(task_label::task::ROUTE_LAN_OBSERVER, async move {
            let lifecycle = &app.managed.lan_lifecycle;
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    event = events.recv() => {
                        if matches!(event, Err(RecvError::Closed)) { break; }
                        // Drain bursts with a fixed deadline, including a lagged receiver.
                        let _ = tokio::time::timeout(Duration::from_millis(100), async {
                            while !matches!(events.recv().await, Err(RecvError::Closed)) {}
                        }).await;
                    }
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {
                        // Check after waking: an API write can fail without
                        // generating a single link event.
                        let state = lifecycle.state.lock().await;
                        if !state.pending && state.missing_ifaces.is_empty() && !state.members.needs_repair() {
                            continue;
                        }
                    }
                }
                let mut state = lifecycle.state.lock().await;
                if *stop.borrow() {
                    break;
                }
                let _ = app.apply_lan(&mut state).await;
            }
        });
        *lifecycle.worker.lock().await = Some(task);
    }

    pub(crate) async fn apply_lan(&self, applied: &mut Applied) -> Result<(), DbError> {
        applied.pending = true;
        if let Err(error) = self.sync_lan(applied).await {
            tracing::error!(%error, "saved LAN topology pending reconciliation");
            return Err(DbError::Validation(LanNetworkConfigError::ApplyPending.into()));
        }
        applied.pending = false;
        Ok(())
    }

    async fn sync_lan(&self, applied: &mut Applied) -> anyhow::Result<()> {
        let managed = &self.managed;
        let service = &managed.lan_network_service;
        let mac = managed.lan_lifecycle.mac;
        let networks = service.list().await?;
        let current = lan_switch::live_lans(&networks).await?;
        for (id, name) in applied.retiring(&networks, current.as_ref(), mac) {
            let key = id.to_string();
            managed.lan_ipv6_service.get_service().stop_service(key.clone()).await;
            managed.dhcp_v4_server_service.get_service().stop_service(key).await;
            self.route_service.remove_ipv4_lan_route(&name).await;
            applied.forget(id);
        }
        let routes = service.static_routes().await?;
        applied
            .sync_routes(&managed.lan_lifecycle.rt, &self.route_service, &networks, routes.clone())
            .await;
        let update = service
            .reconcile_live(mac, &managed.lan_lifecycle.rt, &mut applied.members, current.as_ref())
            .await?;
        applied.missing_ifaces = update.missing_ifaces;
        for network in &networks {
            let id = network.id;
            if applied.active.contains_key(&id) {
                continue;
            }
            let Some(link) = update.state.gateway(network) else { continue };
            if let Some(config) = managed.lan_ipv6_service.find_by_id(id).await? {
                managed.lan_ipv6_service.get_service().update_service_wait(config).await;
            }
            if let Some(config) = managed.dhcp_v4_server_service.find_by_id(id).await? {
                managed.dhcp_v4_server_service.get_service().update_service_wait(config).await;
            }
            applied.active.insert(id, (network.iface_name(), link.clone()));
        }
        applied
            .sync_routes(&managed.lan_lifecycle.rt, &self.route_service, &networks, routes)
            .await;
        applied.members.reconcile(&managed.lan_lifecycle.rt, &update.state, &networks)
    }

    #[cfg(feature = "container")]
    pub(crate) async fn reconcile_container_networks_on_boot(&self) {
        let enabled = self.container_service.materialize_enabled_networks().await;
        if enabled.is_empty() {
            return;
        }
        let mut state = self.managed.lan_lifecycle.state.lock().await;
        for net in &enabled {
            self.ensure_container_lan_network(net).await;
        }
        if let Err(error) = self.apply_lan(&mut state).await {
            tracing::warn!("failed to apply LAN topology for container networks on boot: {error}");
        }
    }

    #[cfg(feature = "container")]
    pub(crate) async fn sync_container_network_lan(
        &self,
        old: Option<&landscape_common::system::container::ContainerNetwork>,
        new: Option<&landscape_common::system::container::ContainerNetwork>,
    ) {
        let mut state = self.managed.lan_lifecycle.state.lock().await;
        let mut needs_apply = false;

        if let Some(old_net) = old {
            let removed_or_replaced = match new {
                None => true,
                Some(new_net) => !new_net.enable || new_net.bridge_name != old_net.bridge_name,
            };
            if removed_or_replaced {
                needs_apply |=
                    self.remove_container_lan_network(&mut state, &old_net.bridge_name).await;
            }
        }

        if let Some(new_net) = new
            && new_net.enable
        {
            self.ensure_container_lan_network(new_net).await;
            // Even if the LanNetwork row already existed, apply so a newly
            // materialized bridge gets its TC member hook immediately.
            needs_apply = true;
        }

        if needs_apply && let Err(error) = self.apply_lan(&mut state).await {
            tracing::warn!("failed to apply LAN topology for container network: {error}");
        }
    }

    #[cfg(feature = "container")]
    async fn ensure_container_lan_network(
        &self,
        net: &landscape_common::system::container::ContainerNetwork,
    ) -> bool {
        use landscape_common::domain::lan::network::{
            CreateLanNetworkConfig, LanNetworkMode, LanNetworkSource,
        };

        let networks = match self.managed.lan_network_service.list().await {
            Ok(list) => list,
            Err(error) => {
                tracing::warn!(
                    "failed to list LAN networks while syncing container bridge '{}': {error}",
                    net.bridge_name
                );
                return false;
            }
        };

        let display_name =
            if net.name.trim().is_empty() { net.bridge_name.clone() } else { net.name.clone() };

        if let Some(mut existing) = networks.into_iter().find(|lan| {
            matches!(
                &lan.mode,
                LanNetworkMode::Interface { iface_name, create_bridge: false }
                    if iface_name == &net.bridge_name
            )
        }) {
            if !existing.enable_routing
                || existing.source != LanNetworkSource::Container
                || existing.name != display_name
            {
                existing.name = display_name;
                existing.enable_routing = true;
                existing.source = LanNetworkSource::Container;
                if let Err(error) =
                    self.managed.lan_network_service.update_container_network_lan(existing).await
                {
                    tracing::warn!(
                        "failed to update linked LAN network for '{}': {error}",
                        net.bridge_name
                    );
                    return false;
                }
                return true;
            }
            return false;
        }

        let create = CreateLanNetworkConfig {
            name: display_name,
            mode: LanNetworkMode::Interface {
                iface_name: net.bridge_name.clone(),
                create_bridge: false,
            },
            enable_routing: true,
            mac: None,
            source: LanNetworkSource::Container,
        };
        if let Err(error) =
            self.managed.lan_network_service.create_container_network_lan(create).await
        {
            tracing::warn!(
                "failed to create linked LAN network for container bridge '{}': {error}",
                net.bridge_name
            );
            return false;
        }
        true
    }

    #[cfg(feature = "container")]
    async fn remove_container_lan_network(&self, state: &mut Applied, bridge_name: &str) -> bool {
        use landscape_common::domain::lan::network::{LanNetworkMode, LanNetworkSource};

        let networks = match self.managed.lan_network_service.list().await {
            Ok(list) => list,
            Err(error) => {
                tracing::warn!(
                    "failed to list LAN networks while removing container bridge '{bridge_name}': {error}"
                );
                return false;
            }
        };

        let Some(existing) = networks.into_iter().find(|lan| {
            lan.source == LanNetworkSource::Container
                && matches!(
                    &lan.mode,
                    LanNetworkMode::Interface { iface_name, create_bridge: false }
                        if iface_name == bridge_name
                )
        }) else {
            return false;
        };

        match self.managed.lan_network_service.delete_container_network_lan(existing.id).await {
            Ok(deleted) => {
                state.forget(existing.id);
                self.apply_lan_network_deleted(deleted).await;
                true
            }
            Err(error) => {
                tracing::warn!(
                    "failed to delete linked LAN network for container bridge '{bridge_name}': {error}"
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_interfaces_are_distinguished_without_a_vid() {
        let mac = MacAddr(2, 0, 0, 0, 0, 1);
        let mut state = Applied::default();
        for index in [1, 2] {
            state.active.insert(
                Uuid::new_v4(),
                (format!("eth{index}"), SwitchLink { index, up: true, mac }),
            );
        }
        assert_eq!(state.retiring(&[], None, mac).len(), 2);
    }
}
