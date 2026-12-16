//! Serialize topology edits, link recovery and the three SVI consumers.
//! DB writes commit first. A failed kernel update is retried from a fresh
//! snapshot, including any service restarts left pending by a partial apply.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use landscape::lan_service::lan_network_service::LanMemberManager;
use landscape::netlink::lan_switch::{self, SwitchLink, SwitchUpdate, svi_name};
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::{LanNetworkConfig, error::LanNetworkConfigError};
use landscape_common::domain::lan::route::RouteLanServiceConfig;
use landscape_common::event::hub::IfaceEventReader;
use landscape_common::net::MacAddr;
use landscape_common::service::controller::ConfigStoreServiceController;
use landscape_ebpf::runtime::EbpfRuntime;
use tokio::sync::{Mutex, broadcast::error::RecvError, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::LandscapeApp;

pub(crate) struct LanLifecycle {
    rt: Arc<EbpfRuntime>,
    mac: MacAddr,
    pub state: Mutex<Applied>,
    stop: watch::Sender<bool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
pub(crate) struct Applied {
    // Service keys stay stable when a VID, MAC or kernel ifindex changes.
    active: BTreeMap<Uuid, (u16, SwitchLink)>,
    routes: BTreeMap<Uuid, RouteLanServiceConfig>,
    pub(crate) members: LanMemberManager,
    pub missing_ifaces: BTreeSet<String>,
    pub pending: bool,
}

impl Applied {
    fn retiring(
        &self,
        desired: &BTreeMap<Uuid, (u16, MacAddr)>,
        live: Option<&BTreeMap<u16, SwitchLink>>,
    ) -> Vec<(Uuid, u16)> {
        self.active
            .iter()
            .filter_map(|(&id, (vid, link))| {
                let unchanged = desired.get(&id) == Some(&(*vid, link.mac))
                    && live.and_then(|links| links.get(vid)) == Some(link);
                (!unchanged).then_some((id, *vid))
            })
            .collect()
    }

    pub fn forget_route(&mut self, id: Uuid) {
        self.routes.remove(&id);
    }

    pub fn forget(&mut self, id: Uuid) {
        self.active.remove(&id);
        self.routes.remove(&id);
    }
}

impl LanLifecycle {
    pub fn new(
        rt: Arc<EbpfRuntime>,
        mac: MacAddr,
        networks: Vec<LanNetworkConfig>,
        routes: &[RouteLanServiceConfig],
        initial: Option<SwitchUpdate>,
    ) -> Self {
        let mut state = Applied {
            routes: routes.iter().map(|c| (c.lan_network_id, c.clone())).collect(),
            ..Default::default()
        };
        if let Some(update) = initial {
            state.missing_ifaces = update.missing_ifaces;
            if let Err(error) = state.members.reconcile(&rt, &update.state, &networks, routes) {
                tracing::error!(%error, "initial LAN member TC setup pending retry");
                state.pending = true;
            }
            for network in networks {
                if let Some(link) = update.state.interfaces.get(&network.vid) {
                    state.active.insert(network.id, (network.vid, link.clone()));
                }
            }
        }
        let (stop, _) = watch::channel(false);
        Self {
            rt,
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
        self.state.lock().await.members.clear();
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
        let current = lan_switch::snapshot().await?;
        let desired: BTreeMap<_, _> =
            networks.iter().map(|n| (n.id, (n.vid, n.mac.unwrap_or(mac)))).collect();
        for (id, vid) in applied.retiring(&desired, current.as_ref().map(|s| &s.interfaces)) {
            let key = id.to_string();
            managed.route_lan_service.get_service().stop_service(key.clone()).await;
            managed.lan_ipv6_service.get_service().stop_service(key.clone()).await;
            managed.dhcp_v4_server_service.get_service().stop_service(key).await;
            self.route_service.remove_ipv4_lan_route(&svi_name(vid)).await;
            applied.forget(id);
        }
        if networks.is_empty() && current.is_none() {
            applied.members.clear();
            managed.lan_lifecycle.rt.set_vmac_topology(Default::default())?;
            applied.missing_ifaces.clear();
            return Ok(());
        }
        let update = service
            .reconcile_live(mac, &managed.lan_lifecycle.rt, &mut applied.members, current.as_ref())
            .await?;
        applied.missing_ifaces = update.missing_ifaces;
        let routes = service.effective_routes().await?;
        // A DHCP/IPv6 toggle may change routing without replacing the SVI.
        // Keep unchanged consumers running, including those on shared trunks.
        let route_manager = managed.route_lan_service.get_service();
        let wanted: BTreeSet<_> = routes.iter().map(|c| c.lan_network_id).collect();
        for id in applied.routes.keys().copied().collect::<Vec<_>>() {
            if !wanted.contains(&id) {
                route_manager.stop_service(id.to_string()).await;
                applied.routes.remove(&id);
            }
        }
        for config in &routes {
            let id = config.lan_network_id;
            if applied.routes.get(&id) != Some(config) {
                route_manager.update_service_wait(config.clone()).await;
                applied.routes.insert(id, config.clone());
            }
        }
        for network in &networks {
            let id = network.id;
            if applied.active.contains_key(&id) {
                continue;
            }
            let link = update
                .state
                .interfaces
                .get(&network.vid)
                .ok_or_else(|| anyhow::anyhow!("missing SVI for LAN {id}"))?;
            if let Some(config) = managed.lan_ipv6_service.find_by_id(id).await? {
                managed.lan_ipv6_service.get_service().update_service_wait(config).await;
            }
            if let Some(config) = managed.dhcp_v4_server_service.find_by_id(id).await? {
                managed.dhcp_v4_server_service.get_service().update_service_wait(config).await;
            }
            applied.active.insert(id, (network.vid, link.clone()));
        }
        applied.members.reconcile(&managed.lan_lifecycle.rt, &update.state, &networks, &routes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_restart_consumers_whose_svi_changed() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mac = MacAddr(2, 0, 0, 0, 0, 1);
        let first = SwitchLink { index: 11, up: true, mac };
        let second = SwitchLink { index: 12, up: true, mac };
        let applied = Applied {
            active: BTreeMap::from([(a, (10, first.clone())), (b, (20, second.clone()))]),
            ..Default::default()
        };
        let mut live = BTreeMap::from([(10, first), (20, second)]);
        let mut desired = BTreeMap::from([(a, (10, mac)), (b, (20, mac))]);
        assert!(applied.retiring(&desired, Some(&live)).is_empty());
        desired.insert(a, (30, mac));
        assert_eq!(applied.retiring(&desired, Some(&live)), vec![(a, 10)]);
        desired.insert(a, (10, MacAddr(2, 0, 0, 0, 0, 2)));
        assert_eq!(applied.retiring(&desired, Some(&live)), vec![(a, 10)]);
        desired.insert(a, (10, mac));
        live.get_mut(&20).unwrap().index = 13;
        assert_eq!(applied.retiring(&desired, Some(&live)), vec![(b, 20)]);
        assert_eq!(applied.retiring(&desired, None).len(), 2);
    }
}
