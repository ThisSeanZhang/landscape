use std::sync::Arc;

use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
    database::error::DbError,
    database::store::{Change, ConfigStore},
    domain::flow::{config::FlowConfig, dataplane::FlowRuleDataplane},
    domain::wan::link::WanLinkHealthState,
    event::dns::DnsEvent,
    event::hub::{EnrolledDeviceEventReader, WanChangeEvent, WanChangeEventReader},
};
use landscape_database::{
    flow_rule::repository::FlowConfigRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::{Mutex, Notify, broadcast::error::RecvError, mpsc};
use uuid::Uuid;

use super::dst_ip_rule_service::DstIpPublication;
use crate::config_service::{
    PendingResync, enrolled_device_service::observe_device_batches, request_on_failure,
};
use crate::sys_service::route::IpRouteService;

#[derive(Clone)]
pub struct FlowRuleService {
    store: FlowConfigRepository,
    dns_events_tx: mpsc::Sender<DnsEvent>,
    route_service: Arc<IpRouteService>,
    dataplane: Arc<dyn FlowRuleDataplane>,
    match_refresh: Arc<Mutex<()>>,
    resync: Arc<Notify>,
    dst_ip: Arc<DstIpPublication>,
}

impl FlowRuleService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        dns_events_tx: mpsc::Sender<DnsEvent>,
        route_service: IpRouteService,
        device_reader: EnrolledDeviceEventReader,
        mut wan_changes: WanChangeEventReader,
        dataplane: Arc<dyn FlowRuleDataplane>,
        dst_ip: Arc<DstIpPublication>,
    ) -> Self {
        let store = store_provider.flow_rule_store();
        let result = Self {
            store,
            dns_events_tx,
            route_service: Arc::new(route_service),
            dataplane,
            match_refresh: Arc::default(),
            dst_ip,
            resync: Arc::default(),
        };
        // Readers are subscribed before the initial sync. Changes during the
        // sync trigger a redundant, idempotent refresh.
        result.refresh_flow_matches().await;
        let mut pending = PendingResync::default();
        pending.record(
            task_label::task::FLOW_WAN_ROUTE_OBSERVER,
            Self::sync_all_flow_wan_targets(&result.store, &result.route_service).await,
        );

        spawn_task(task_label::task::FLOW_RULE_OBSERVER, result.observe_devices(device_reader));

        // IpRouteService owns the WAN broadcast senders. An observer waiting
        // for closure must not itself keep those senders alive.
        let routes = Arc::downgrade(&result.route_service);
        let store = result.store.clone();
        spawn_task(task_label::task::FLOW_WAN_ROUTE_OBSERVER, async move {
            loop {
                tokio::select! {
                    biased;
                    _ = pending.retry(), if pending.is_pending() => {}
                    event = wan_changes.recv() => match event {
                        Err(RecvError::Closed) => break,
                        _ if pending.is_pending() => continue,
                        Ok(WanChangeEvent::Route(_)) => {}
                        Ok(WanChangeEvent::Health(event)) => {
                            // Only transitions into or out of Unhealthy affect target eligibility.
                            if event.from != WanLinkHealthState::Unhealthy
                                && event.to != WanLinkHealthState::Unhealthy
                            {
                                continue;
                            }
                        }
                        Err(RecvError::Lagged(missed)) => {
                            tracing::warn!(missed, "flow observer missed WAN changes, resyncing");
                        }
                    }
                }
                let Some(routes) = routes.upgrade() else { break };
                pending.record(
                    task_label::task::FLOW_WAN_ROUTE_OBSERVER,
                    Self::sync_all_flow_wan_targets(&store, &routes).await,
                );
            }
        });

        result
    }

    fn observe_devices(
        &self,
        reader: EnrolledDeviceEventReader,
    ) -> impl Future<Output = ()> + use<> {
        let store = self.store.clone();
        let dataplane = self.dataplane.clone();
        let match_refresh = self.match_refresh.clone();
        let resync = self.resync.clone();
        async move {
            observe_device_batches(reader, task_label::task::FLOW_RULE_OBSERVER, &resync, || {
                Self::try_refresh_flow_matches(&store, dataplane.as_ref(), &match_refresh)
            })
            .await;
        }
    }

    pub async fn refresh_flow_matches(&self) {
        request_on_failure(
            task_label::task::FLOW_RULE_OBSERVER,
            &self.resync,
            Self::try_refresh_flow_matches(
                &self.store,
                self.dataplane.as_ref(),
                &self.match_refresh,
            )
            .await,
        );
    }

    async fn try_refresh_flow_matches(
        store: &FlowConfigRepository,
        dataplane: &dyn FlowRuleDataplane,
        match_refresh: &Mutex<()>,
    ) -> Result<(), DbError> {
        // A retry resolving devices must not publish an old snapshot after a controller deletion.
        let _guard = match_refresh.lock().await;
        let runtime_configs = store.list_runtime_configs().await?;
        dataplane.sync_flow_matches(&runtime_configs);
        Ok(())
    }

    /// Recompute every flow's WAN target selectors from the current store
    /// contents against the route service's WAN state.
    async fn sync_all_flow_wan_targets(
        store: &FlowConfigRepository,
        routes: &IpRouteService,
    ) -> Result<(), DbError> {
        let configs = store.list().await?;
        routes.sync_flow_wan_targets(&configs).await;
        Ok(())
    }
}

impl ConfigStoreFlowController for FlowRuleService {}

#[async_trait::async_trait]
impl ConfigStoreController for FlowRuleService {
    type Id = Uuid;
    type Config = FlowConfig;
    type Store = FlowConfigRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::domain::flow::FlowRuleConfigError::NotFound(id).into()
    }

    async fn notify_changed(&self, changes: Vec<Change<Self::Config>>) {
        self.refresh_flow_matches().await;
        let configs: Vec<FlowConfig> = changes.into_iter().map(|change| change.new).collect();
        self.route_service.sync_flow_wan_targets(&configs).await;
    }

    async fn notify_deleted(&self, old: Self::Config) {
        let flow_id = old.flow_id;
        self.dst_ip.clear_flow(flow_id, self.dataplane.as_ref()).await;
        self.refresh_flow_matches().await;
        self.route_service.clear_flow_wan_targets(flow_id).await;
        let _ = self.dns_events_tx.send(DnsEvent::RulesChanged { flow_id: Some(flow_id) }).await;
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::store::InternalConfigStore;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use landscape_common::database::FlowId;
    use landscape_common::domain::flow::config::{FlowBalanceMode, FlowConfig};
    use landscape_common::domain::flow::dataplane::NoopFlowRuleDataplane;
    use landscape_common::domain::flow::{
        FlowTarget, RuntimeFlowConfig, WeightedFlowTarget, ip_mark::IpMarkInfo,
    };
    use landscape_common::domain::wan::link::{WanLinkHealthInfo, WanLinkHealthState};
    use landscape_common::route::dataplane::RouteTableDataplane;
    use landscape_common::route::{
        LanRouteInfo, RouteTargetInfo, WanRouteTarget,
        dataplane::{PublishError, PublishOutcome, WanTargetBatch, WanTargetCandidate},
    };
    use landscape_database::provider::LandscapeDBServiceProvider;
    use tokio::sync::mpsc;
    use uuid::Uuid;

    use super::*;

    #[derive(Default)]
    struct RecordingRouteDataplane {
        slots_v4: Mutex<HashMap<FlowId, Vec<WanTargetCandidate>>>,
        slots_v6: Mutex<HashMap<FlowId, Vec<WanTargetCandidate>>>,
    }

    impl RecordingRouteDataplane {
        fn target_ifaces_v4(&self, flow_id: FlowId) -> Vec<(u32, u32)> {
            self.slots_v4
                .lock()
                .unwrap()
                .get(&flow_id)
                .map(|v| v.iter().map(|t| (t.ifindex, t.weight)).collect())
                .unwrap_or_default()
        }

        fn target_ifaces_v6(&self, flow_id: FlowId) -> Vec<(u32, u32)> {
            self.slots_v6
                .lock()
                .unwrap()
                .get(&flow_id)
                .map(|v| v.iter().map(|t| (t.ifindex, t.weight)).collect())
                .unwrap_or_default()
        }
    }

    #[async_trait::async_trait]
    impl RouteTableDataplane for RecordingRouteDataplane {
        fn add_lan_route(&self, _info: LanRouteInfo) {}
        fn del_lan_route(&self, _info: LanRouteInfo) {}
        async fn replace_wan_targets(
            &self,
            batch: &WanTargetBatch,
        ) -> Result<PublishOutcome, PublishError> {
            for (updates, slots) in [(&batch.v4, &self.slots_v4), (&batch.v6, &self.slots_v6)] {
                let mut slots = slots.lock().unwrap();
                for update in updates {
                    if update.candidates.is_empty() {
                        slots.remove(&update.flow_id);
                    } else {
                        slots.insert(update.flow_id, update.candidates.clone());
                    }
                }
            }
            Ok(PublishOutcome::TargetsChanged)
        }
        async fn sync_kernel_default_ipv4(&self, _nexthops: &[RouteTargetInfo]) -> bool {
            true
        }
        async fn sync_kernel_default_ipv6(&self, _nexthops: &[RouteTargetInfo]) -> bool {
            true
        }
        fn invalidate_lan_cache(&self) {}
    }

    fn health(link_id: Uuid, state: WanLinkHealthState) -> WanLinkHealthInfo {
        WanLinkHealthInfo {
            link_id,
            state,
            consecutive_failures: if state == WanLinkHealthState::Unhealthy { 4 } else { 0 },
            targets: Vec::new(),
            rtt_ewma_ms: None,
            loss_ewma: None,
            last_success_at: None,
            last_failure_at: None,
            updated_at: 0.0,
        }
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..200 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition not satisfied in time");
    }

    #[tokio::test]
    async fn health_events_drive_zero_redial_ecmp_failover_and_isolated_fail_open() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let dataplane = Arc::new(RecordingRouteDataplane::default());
        let hub = landscape_common::event::hub::EventHub::new();
        let route_service = IpRouteService::with_events(dataplane.clone(), hub.route_sender());
        let events = hub.spawn();

        let wan1_id = Uuid::new_v4();
        let wan2_id = Uuid::new_v4();

        // Flow 2 and 5 use ECMP, Flow 4 is isolated and Flow 6 prefers WAN2.
        let flow_store = provider.flow_rule_store();
        let wan1 = WeightedFlowTarget::new(
            FlowTarget::Interface { name: "wan1".to_string(), link_id: wan1_id },
            2,
        );
        let wan2 = WeightedFlowTarget::new(
            FlowTarget::Interface { name: "wan2".to_string(), link_id: wan2_id },
            3,
        );
        let dual_targets = vec![wan1, wan2.clone()];
        for (flow_id, balance_mode, targets) in [
            (2, FlowBalanceMode::DstIp, dual_targets.clone()),
            (4, FlowBalanceMode::DstIp, vec![WeightedFlowTarget::new(wan2.target, 1)]),
            (5, FlowBalanceMode::DstIp, dual_targets.clone()),
            (6, FlowBalanceMode::Failover, dual_targets),
        ] {
            flow_store
                .upsert_unchecked(FlowConfig {
                    id: Uuid::new_v4(),
                    enable: true,
                    flow_id,
                    flow_match_rules: Vec::new(),
                    flow_targets: targets,
                    balance_mode,
                    name: format!("flow-{flow_id}"),
                    remark: String::new(),
                    update_at: 0.0,
                })
                .await
                .unwrap();
        }

        let (dns_tx, _dns_rx) = mpsc::channel(8);
        let _flow_service = FlowRuleService::new(
            provider,
            dns_tx,
            route_service.clone(),
            events.subscribe_device(),
            events.subscribe_wan_changes(),
            Arc::new(NoopFlowRuleDataplane),
            Arc::default(),
        )
        .await;

        // Bring up IPv4 + IPv6 routes on both WANs.
        route_service
            .insert_ipv4_link_route(
                wan1_id,
                WanRouteTarget::link(
                    2,
                    RouteTargetInfo::new_gateway_v4(
                        10,
                        "wan1",
                        None,
                        Ipv4Addr::new(198, 51, 100, 10),
                        Ipv4Addr::new(198, 51, 100, 1),
                        true,
                    ),
                ),
            )
            .await;
        route_service
            .insert_ipv6_link_route(
                wan1_id,
                WanRouteTarget::link(
                    2,
                    RouteTargetInfo::new_gateway_v6(
                        10,
                        "wan1",
                        None,
                        Ipv6Addr::new(0x240e, 1, 0, 0, 0, 0, 0, 1),
                        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                        true,
                    ),
                ),
            )
            .await;
        route_service
            .insert_ipv4_link_route(
                wan2_id,
                WanRouteTarget::link(
                    3,
                    RouteTargetInfo::new_gateway_v4(
                        11,
                        "wan2",
                        None,
                        Ipv4Addr::new(203, 0, 113, 10),
                        Ipv4Addr::new(203, 0, 113, 1),
                        false,
                    ),
                ),
            )
            .await;
        route_service
            .insert_ipv6_link_route(
                wan2_id,
                WanRouteTarget::link(
                    3,
                    RouteTargetInfo::new_gateway_v6(
                        11,
                        "wan2",
                        None,
                        Ipv6Addr::new(0x2409, 2, 0, 0, 0, 0, 0, 1),
                        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                        false,
                    ),
                ),
            )
            .await;

        let dual = vec![(10, 2), (11, 3)];
        let only_wan2_ecmp = vec![(11, 3)];
        let only_wan1_ecmp = vec![(10, 2)];
        let isolated_wan2 = vec![(11, 1)];
        let failover_uses = |iface| {
            dataplane.target_ifaces_v4(6) == vec![(iface, 1)]
                && dataplane.target_ifaces_v6(6) == vec![(iface, 1)]
        };

        wait_until(|| {
            dataplane.target_ifaces_v4(5) == dual
                && dataplane.target_ifaces_v6(5) == dual
                && failover_uses(11)
        })
        .await;
        assert_eq!(dataplane.target_ifaces_v4(2), dual);
        assert_eq!(dataplane.target_ifaces_v6(2), dual);
        assert_eq!(dataplane.target_ifaces_v4(4), isolated_wan2);
        assert_eq!(dataplane.target_ifaces_v6(4), isolated_wan2);

        // An IPv6-only outage must leave IPv4 weights and its preferred WAN intact.
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan2_id, WanLinkHealthState::Unhealthy),
            )
            .await;
        wait_until(|| {
            dataplane.target_ifaces_v6(5) == only_wan1_ecmp
                && dataplane.target_ifaces_v6(6) == vec![(10, 1)]
        })
        .await;
        assert_eq!(dataplane.target_ifaces_v4(5), dual);
        assert_eq!(dataplane.target_ifaces_v4(6), isolated_wan2);

        route_service.update_link_health(health(wan2_id, WanLinkHealthState::Unhealthy)).await;
        wait_until(|| failover_uses(10)).await;
        route_service.update_link_health(health(wan2_id, WanLinkHealthState::Healthy)).await;
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan2_id, WanLinkHealthState::Healthy),
            )
            .await;
        wait_until(|| failover_uses(11)).await;

        // WAN1 flips Unhealthy: Flow 2 and Flow 5 converge both v4 & v6 to WAN2 in 0s.
        route_service.update_link_health(health(wan1_id, WanLinkHealthState::Unhealthy)).await;
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan1_id, WanLinkHealthState::Unhealthy),
            )
            .await;
        wait_until(|| {
            dataplane.target_ifaces_v4(5) == only_wan2_ecmp
                && dataplane.target_ifaces_v6(5) == only_wan2_ecmp
                && dataplane.target_ifaces_v4(2) == only_wan2_ecmp
                && dataplane.target_ifaces_v6(2) == only_wan2_ecmp
        })
        .await;
        assert_eq!(dataplane.target_ifaces_v4(4), isolated_wan2);
        assert_eq!(dataplane.target_ifaces_v6(4), isolated_wan2);

        // Both WAN1 & WAN2 Unhealthy: Flow 2 & Flow 5 fail-open back to both targets; Flow 4 stays WAN2.
        route_service.update_link_health(health(wan2_id, WanLinkHealthState::Unhealthy)).await;
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan2_id, WanLinkHealthState::Unhealthy),
            )
            .await;
        wait_until(|| {
            dataplane.target_ifaces_v4(5) == dual
                && dataplane.target_ifaces_v6(5) == dual
                && failover_uses(11)
        })
        .await;
        assert_eq!(dataplane.target_ifaces_v4(4), isolated_wan2);
        assert_eq!(dataplane.target_ifaces_v6(4), isolated_wan2);

        // WAN1 recovers Healthy while WAN2 stays Unhealthy: Flow 2 & Flow 5 converge to WAN1,
        // while isolated Flow 4 MUST remain pinned to WAN2 (never leak to WAN1).
        route_service.update_link_health(health(wan1_id, WanLinkHealthState::Healthy)).await;
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan1_id, WanLinkHealthState::Healthy),
            )
            .await;
        wait_until(|| {
            dataplane.target_ifaces_v4(5) == only_wan1_ecmp
                && dataplane.target_ifaces_v6(5) == only_wan1_ecmp
                && dataplane.target_ifaces_v4(2) == only_wan1_ecmp
                && dataplane.target_ifaces_v6(2) == only_wan1_ecmp
                && failover_uses(10)
        })
        .await;
        assert_eq!(dataplane.target_ifaces_v4(4), isolated_wan2);
        assert_eq!(dataplane.target_ifaces_v6(4), isolated_wan2);

        // WAN2 recovers Healthy: Flow 2 & Flow 5 restore 2:3 dual-stack ECMP.
        route_service.update_link_health(health(wan2_id, WanLinkHealthState::Healthy)).await;
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan2_id, WanLinkHealthState::Healthy),
            )
            .await;
        wait_until(|| {
            dataplane.target_ifaces_v4(5) == dual
                && dataplane.target_ifaces_v6(5) == dual
                && dataplane.target_ifaces_v4(2) == dual
                && dataplane.target_ifaces_v6(2) == dual
                && failover_uses(11)
        })
        .await;

        // Stopping HC clears a previous Unhealthy verdict. An unmonitored WAN2
        // is just as eligible as the verified Healthy WAN1, so its priority wins.
        route_service.update_link_health(health(wan2_id, WanLinkHealthState::Unhealthy)).await;
        route_service
            .update_family_health(
                landscape_common::domain::ddns::IpFamily::Ipv6,
                health(wan2_id, WanLinkHealthState::Unhealthy),
            )
            .await;
        wait_until(|| failover_uses(10)).await;
        route_service.clear_link_health(wan2_id).await;
        route_service
            .clear_family_health(landscape_common::domain::ddns::IpFamily::Ipv6, wan2_id)
            .await;
        wait_until(|| failover_uses(11)).await;

        // Losing just the IPv4 route moves only IPv4 to WAN1 for failover only.
        route_service.remove_ipv4_link_route(wan2_id).await;
        wait_until(|| {
            dataplane.target_ifaces_v4(6) == vec![(10, 1)]
                && dataplane.target_ifaces_v6(6) == vec![(11, 1)]
        })
        .await;
        assert_eq!(dataplane.target_ifaces_v4(5), only_wan1_ecmp);
        assert_eq!(dataplane.target_ifaces_v6(5), dual);
    }

    #[tokio::test]
    async fn pending_observers_do_not_keep_their_wan_senders_alive() {
        use landscape_database::repository::Repository;
        use sea_orm::ConnectionTrait;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        db.flow_rule_store().db().execute_unprepared("DROP TABLE flow_configs").await.unwrap();
        let (routes, events) = landscape_core::route::test_ip_route_with_events();
        let mut changes = events.subscribe_wan_changes();
        let service = FlowRuleService::new(
            db,
            mpsc::channel(1).0,
            routes,
            events.subscribe_device(),
            events.subscribe_wan_changes(),
            Arc::new(NoopFlowRuleDataplane),
            Arc::default(),
        )
        .await;
        drop(service);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), changes.recv()).await.unwrap(),
            Err(RecvError::Closed),
        );
    }

    fn recording_service(
        store: FlowConfigRepository,
    ) -> (FlowRuleService, mpsc::UnboundedReceiver<Vec<RuntimeFlowConfig>>) {
        struct Matches(mpsc::UnboundedSender<Vec<RuntimeFlowConfig>>);

        impl FlowRuleDataplane for Matches {
            fn sync_flow_matches(&self, configs: &[RuntimeFlowConfig]) {
                self.0.send(configs.to_vec()).unwrap();
            }
            fn set_dst_ip_marks(&self, _: u32, _: Vec<IpMarkInfo>) {}
            fn invalidate_lan_cache(&self) {}
        }

        let (matches, calls) = mpsc::unbounded_channel();
        let service = FlowRuleService {
            store,
            dns_events_tx: mpsc::channel(1).0,
            route_service: Arc::new(landscape_core::route::test_used_ip_route()),
            dataplane: Arc::new(Matches(matches)),
            match_refresh: Arc::default(),
            resync: Arc::default(),
            dst_ip: Arc::default(),
        };
        (service, calls)
    }

    #[tokio::test]
    async fn failed_controller_refresh_retries_writes_and_deletes_without_device_events() {
        use crate::config_service::observer_test_support::{burst, retry_lagged_read};
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.flow_rule_store();
        let change = store
            .insert_unchecked(FlowConfig {
                id: Uuid::new_v4(),
                enable: true,
                flow_id: 7,
                flow_match_rules: vec![],
                flow_targets: vec![],
                balance_mode: FlowBalanceMode::default(),
                name: "test".into(),
                remark: String::new(),
                update_at: 0.0,
            })
            .await
            .unwrap();
        let (service, mut calls) = recording_service(store.clone());
        for deleted in [false, true] {
            if deleted {
                store.delete_and_get(change.new.id).await.unwrap().unwrap();
            }
            let (tx, rx) = burst(0);
            let controller = service.clone();
            let change = change.clone();
            let task = retry_lagged_read(&store, "flow_configs", |conn| async move {
                // The controller's post-commit read and the observer's first read
                // both fail. Only the observer uses the metered connection.
                let mut observer = controller.clone();
                observer.store = FlowConfigRepository::new(conn);
                if deleted {
                    controller.notify_deleted(change.new).await;
                } else {
                    controller.notify_changed(vec![change]).await;
                }
                observer.observe_devices(rx).await;
            })
            .await;
            let synced =
                tokio::time::timeout(Duration::from_secs(5), calls.recv()).await.unwrap().unwrap();
            assert_eq!(synced.len(), usize::from(!deleted));
            if !deleted {
                assert_eq!(synced[0].flow_id, 7);
            }
            drop(tx);
            task.await.unwrap();
        }
    }

    fn device_flow(device_id: Uuid) -> FlowConfig {
        use landscape_common::domain::flow::{FlowEntryMatchMode, FlowEntryRule};

        FlowConfig {
            id: Uuid::new_v4(),
            enable: true,
            flow_id: 2,
            flow_match_rules: vec![FlowEntryRule {
                mode: FlowEntryMatchMode::Device { device_id },
                qos: None,
            }],
            flow_targets: vec![],
            balance_mode: FlowBalanceMode::default(),
            name: "test".into(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn paused_device_retry_cannot_republish_a_deleted_flow() {
        use crate::config_service::observer_test_support::*;
        use landscape_database::repository::Repository;
        use std::sync::atomic::Ordering;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.flow_rule_store();
        let client = device(10, Some(network(&db, 1).await));
        db.enrolled_device_store().insert_unchecked(client.clone()).await.unwrap();
        let flow = store.insert_unchecked(device_flow(client.id)).await.unwrap().new;
        let (conn, reads) = count_queries(&store);
        let (service, mut calls) = recording_service(FlowConfigRepository::new(conn));
        let (tx, rx) = burst(0);
        service.resync.notify_one();
        let mut retry = std::pin::pin!(service.observe_devices(rx));
        let mut delete = std::pin::pin!(store.delete_and_get(flow.id));

        // Queue the flow SELECT and then the deletion on SQLite's only connection.
        // The retry's second SELECT (device resolution) must wait for the delete.
        let busy = store.db().get_sqlite_connection_pool().acquire().await.unwrap();
        assert!(futures::poll!(&mut retry).is_pending());
        assert!(futures::poll!(&mut delete).is_pending());
        drop(busy);
        let old = tokio::select! {
            result = &mut delete => result.unwrap().unwrap(),
            _ = &mut retry => panic!("observer stopped before device resolution"),
        };
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        assert!(service.match_refresh.try_lock().is_err());

        let mut controller = service.notify_deleted(old);
        assert!(futures::poll!(&mut controller).is_pending());
        drop(tx);
        retry.await;
        // The waiting controller now owns the next refresh, even before it is polled again.
        assert!(service.match_refresh.try_lock().is_err());
        controller.await;
        assert_eq!(calls.try_recv().unwrap()[0].flow_id, flow.flow_id);
        assert!(calls.try_recv().unwrap().is_empty());
        assert!(calls.is_empty());
    }

    #[tokio::test]
    async fn flow_observer_recovers_from_lag_and_coalesces_bursts() {
        use crate::config_service::observer_test_support::*;
        use landscape_common::domain::flow::ResolvedFlowEntryMatchMode;
        use landscape_common::event::hub::EnrolledDeviceEvent;
        use std::{sync::atomic::Ordering, time::Instant};

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let client = device(10, Some(network(&db, 1).await));
        db.flow_rule_store().insert_unchecked(device_flow(client.id)).await.unwrap();
        let (conn, queries) = count_queries(&db.flow_rule_store());
        let (service, mut calls) = recording_service(FlowConfigRepository::new(conn));
        for before in [true, false] {
            let (tx, mut rx) = burst(64);
            drop(tx);
            let start = Instant::now();
            if before {
                for _ in 0..64 {
                    rx.recv().await.unwrap();
                    service.refresh_flow_matches().await;
                }
            } else {
                service.observe_devices(rx).await;
            }
            let reads = queries.swap(0, Ordering::Relaxed);
            let syncs = calls.len();
            report(
                if before { "Flow 64 before" } else { "Flow 64 after" },
                start.elapsed(),
                reads,
                syncs,
            );
            assert_eq!((reads, syncs), if before { (128, 64) } else { (2, 1) });
            for _ in 0..syncs {
                assert!(calls.try_recv().unwrap()[0].flow_match_rules.is_empty());
            }
        }

        let devices = db.enrolled_device_store();
        devices.insert_unchecked(client.clone()).await.unwrap();
        let (tx, rx) = burst(129);
        let task = retry_lagged_read(&db.flow_rule_store(), "flow_configs", |conn| async move {
            let mut service = service;
            service.store = FlowConfigRepository::new(conn);
            service.observe_devices(rx).await;
        })
        .await;
        let synced =
            tokio::time::timeout(Duration::from_secs(5), calls.recv()).await.unwrap().unwrap();
        assert_eq!(
            synced[0].flow_match_rules[0].mode,
            ResolvedFlowEntryMatchMode::Mac { mac_addr: client.mac }
        );

        devices.delete_and_get(client.id).await.unwrap();
        tx.send(EnrolledDeviceEvent::Deleted { old: client }).unwrap();
        drop(tx);
        task.await.unwrap();
        assert!(calls.try_recv().unwrap()[0].flow_match_rules.is_empty());
    }
}
