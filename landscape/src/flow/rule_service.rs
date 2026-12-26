use std::sync::Arc;

use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
    database::store::{Change, ConfigStore},
    domain::flow::{config::FlowConfig, dataplane::FlowRuleDataplane},
    domain::wan::link::WanLinkHealthState,
    event::dns::DnsEvent,
    event::hub::{EnrolledDeviceEventReader, WanChangeEvent, WanChangeEventReader},
};
use landscape_database::{
    flow_rule::repository::FlowConfigRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::{broadcast::error::RecvError, mpsc};
use uuid::Uuid;

use crate::sys_service::route::IpRouteService;

#[derive(Clone)]
pub struct FlowRuleService {
    store: FlowConfigRepository,
    dns_events_tx: mpsc::Sender<DnsEvent>,
    route_service: IpRouteService,
    dataplane: Arc<dyn FlowRuleDataplane>,
}

impl FlowRuleService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        dns_events_tx: mpsc::Sender<DnsEvent>,
        route_service: IpRouteService,
        device_reader: EnrolledDeviceEventReader,
        mut wan_changes: WanChangeEventReader,
        dataplane: Arc<dyn FlowRuleDataplane>,
    ) -> Self {
        let store = store_provider.flow_rule_store();
        let result = Self { store, dns_events_tx, route_service, dataplane };
        // Readers are subscribed before the initial sync. Changes during the
        // sync trigger a redundant, idempotent refresh.
        result.refresh_flow_matches().await;
        result.sync_all_flow_wan_targets().await;

        let this = result.clone();
        spawn_task(task_label::task::FLOW_RULE_OBSERVER, async move {
            let mut rx = device_reader;
            while rx.recv().await.is_ok() {
                this.refresh_flow_matches().await;
            }
        });

        let this = result.clone();
        spawn_task(task_label::task::FLOW_WAN_ROUTE_OBSERVER, async move {
            loop {
                match wan_changes.recv().await {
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
                    Err(RecvError::Closed) => break,
                }
                this.sync_all_flow_wan_targets().await;
            }
        });

        result
    }

    pub async fn refresh_flow_matches(&self) {
        let runtime_configs = match self.store.list_runtime_configs().await {
            Ok(runtime_configs) => runtime_configs,
            Err(error) => {
                tracing::error!("failed to load flow runtime configs: {error:?}");
                return;
            }
        };

        self.dataplane.sync_flow_matches(&runtime_configs);
    }

    /// Recompute every flow's WAN target selectors from the current store
    /// contents against the route service's WAN state.
    async fn sync_all_flow_wan_targets(&self) {
        let configs = self.store.list().await.unwrap_or_else(|error| {
            tracing::error!("failed to load flow configs for wan target sync: {error:?}");
            Vec::new()
        });
        self.route_service.sync_flow_wan_targets(&configs).await;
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
        self.refresh_flow_matches().await;
        // Legacy flows can still share the numeric ID and its destination rules.
        let remaining = match self.list_flow_configs(flow_id).await {
            Ok(remaining) => remaining,
            Err(error) => {
                tracing::error!(flow_id, ?error, "failed to load remaining flow owners");
                return;
            }
        };
        let last_owner = remaining.is_empty();
        if last_owner {
            self.route_service.clear_flow_wan_targets(flow_id).await;
        } else {
            // A disabled owner would clear the same selector an enabled owner publishes.
            let sync_owner = remaining.iter().find(|flow| flow.enable).unwrap_or(&remaining[0]);
            self.route_service.sync_flow_wan_targets(std::slice::from_ref(sync_owner)).await;
        }
        let _ = self.dns_events_tx.send(DnsEvent::RulesChanged { flow_id: Some(flow_id) }).await;
        if last_owner {
            self.dataplane.set_dst_ip_marks(flow_id, vec![]);
            self.dataplane.set_dst_port_marks(flow_id, vec![]);
        }
        self.dataplane.invalidate_lan_cache();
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
    use landscape_common::domain::flow::{FlowTarget, WeightedFlowTarget};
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
        batches: Mutex<Vec<WanTargetBatch>>,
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
            self.batches.lock().unwrap().push(batch.clone());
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

    async fn legacy_flow_service(
        routes: Arc<RecordingRouteDataplane>,
        dataplane: Arc<dyn FlowRuleDataplane>,
    ) -> (FlowRuleService, mpsc::Receiver<DnsEvent>, Uuid) {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let (dns_events_tx, dns_rx) = mpsc::channel(8);
        let service = FlowRuleService {
            store: db.flow_rule_store(),
            dns_events_tx,
            route_service: IpRouteService::new(routes),
            dataplane,
        };
        let link_id = Uuid::new_v4();
        let gateway = RouteTargetInfo::new_gateway_v4(
            10,
            "wan1",
            None,
            Ipv4Addr::new(198, 51, 100, 10),
            Ipv4Addr::new(198, 51, 100, 1),
            true,
        );
        service
            .route_service
            .insert_ipv4_link_route(link_id, WanRouteTarget::link(2, gateway))
            .await;
        (service, dns_rx, link_id)
    }

    fn legacy_flow(link_id: Uuid, enable: bool, weight: u32) -> FlowConfig {
        FlowConfig {
            id: Uuid::new_v4(),
            enable,
            flow_id: 7,
            flow_match_rules: vec![],
            flow_targets: vec![WeightedFlowTarget::new(
                FlowTarget::Interface { name: "wan1".into(), link_id },
                weight,
            )],
            balance_mode: Default::default(),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn deleting_a_legacy_flow_syncs_only_the_enabled_survivor() {
        let routes = Arc::new(RecordingRouteDataplane::default());
        let (service, _dns_rx, link_id) =
            legacy_flow_service(routes.clone(), Arc::new(NoopFlowRuleDataplane)).await;
        service.store.upsert_unchecked(legacy_flow(link_id, false, 2)).await.unwrap();
        service.store.upsert_unchecked(legacy_flow(link_id, true, 3)).await.unwrap();
        let victim = service.store.upsert_unchecked(legacy_flow(link_id, true, 1)).await.unwrap();
        let victim_id = victim.new.id;
        service.notify_changed(vec![victim]).await;
        assert_eq!(routes.target_ifaces_v4(7), vec![(10, 1)]);
        routes.batches.lock().unwrap().clear();

        service.delete_or_err(victim_id).await.unwrap();

        // A clear followed by an update would also leave the correct final weight.
        let batches = routes.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].v4.len(), 1);
        assert_eq!(batches[0].v6.len(), 1);
        assert_eq!(routes.target_ifaces_v4(7), vec![(10, 3)]);
    }

    #[tokio::test]
    async fn only_the_last_legacy_flow_owner_clears_wan_targets_and_destination_marks() {
        use landscape_common::domain::flow::{IpMarkInfo, PortMarkInfo, RuntimeFlowConfig};
        use landscape_database::repository::Repository;

        #[derive(Default)]
        struct RecordingFlowDataplane {
            ip_clears: Mutex<Vec<FlowId>>,
            port_clears: Mutex<Vec<FlowId>>,
            invalidations: Mutex<usize>,
        }

        impl FlowRuleDataplane for RecordingFlowDataplane {
            fn sync_flow_matches(&self, _configs: &[RuntimeFlowConfig]) {}

            fn set_dst_ip_marks(&self, flow_id: FlowId, ips: Vec<IpMarkInfo>) {
                assert!(ips.is_empty());
                self.ip_clears.lock().unwrap().push(flow_id);
            }

            fn set_dst_port_marks(&self, flow_id: FlowId, ports: Vec<PortMarkInfo>) {
                assert!(ports.is_empty());
                self.port_clears.lock().unwrap().push(flow_id);
            }

            fn invalidate_lan_cache(&self) {
                *self.invalidations.lock().unwrap() += 1;
            }
        }

        let routes = Arc::new(RecordingRouteDataplane::default());
        let marks = Arc::new(RecordingFlowDataplane::default());
        let (service, mut dns_rx, link_id) =
            legacy_flow_service(routes.clone(), marks.clone()).await;
        let survivor =
            service.store.upsert_unchecked(legacy_flow(link_id, true, 3)).await.unwrap().new;
        let victim = service.store.upsert_unchecked(legacy_flow(link_id, true, 1)).await.unwrap();
        let victim_id = victim.new.id;
        // Force the victim's weight live so skipping the resync would also fail.
        service.notify_changed(vec![victim]).await;
        assert_eq!(routes.target_ifaces_v4(7), vec![(10, 1)]);

        let deleted = service.delete_or_err(victim_id).await.unwrap();
        assert_eq!(routes.target_ifaces_v4(7), vec![(10, 3)]);
        assert!(marks.ip_clears.lock().unwrap().is_empty());
        assert!(marks.port_clears.lock().unwrap().is_empty());
        assert!(matches!(dns_rx.try_recv(), Ok(DnsEvent::RulesChanged { flow_id: Some(7) })));
        assert_eq!(*marks.invalidations.lock().unwrap(), 1);

        // A failed ownership query must also preserve the live state.
        let store = LandscapeDBServiceProvider::mem_test_db().await.flow_rule_store();
        store.db().close_by_ref().await.unwrap();
        FlowRuleService { store, ..service.clone() }.notify_deleted(deleted).await;
        assert_eq!(routes.target_ifaces_v4(7), vec![(10, 3)]);
        assert!(marks.ip_clears.lock().unwrap().is_empty());
        assert!(marks.port_clears.lock().unwrap().is_empty());

        service.delete_or_err(survivor.id).await.unwrap();
        assert!(routes.target_ifaces_v4(7).is_empty());
        assert_eq!(*marks.ip_clears.lock().unwrap(), vec![7]);
        assert_eq!(*marks.port_clears.lock().unwrap(), vec![7]);
        assert!(matches!(dns_rx.try_recv(), Ok(DnsEvent::RulesChanged { flow_id: Some(7) })));
        assert_eq!(*marks.invalidations.lock().unwrap(), 2);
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
}
