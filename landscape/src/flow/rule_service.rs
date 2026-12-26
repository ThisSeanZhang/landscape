use std::collections::BTreeSet;
use std::sync::Arc;

use super::dst_ip_rule_service::{DstIpRuleService, RETRY_INITIAL, RETRY_MAX};
use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
    database::store::{Change, ConfigStore},
    domain::flow::config::FlowConfig,
    domain::wan::link::WanLinkHealthState,
    event::dns::DnsEvent,
    event::hub::{EnrolledDeviceEventReader, WanChangeEvent, WanChangeEventReader},
};
use landscape_database::{
    flow_rule::repository::FlowConfigRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::{Mutex as AsyncMutex, broadcast::error::RecvError, mpsc};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::sys_service::route::IpRouteService;

#[derive(Clone)]
pub struct FlowRuleService {
    store: FlowConfigRepository,
    dns_events_tx: mpsc::Sender<DnsEvent>,
    route_service: IpRouteService,
    dst_ip_rules: DstIpRuleService,
    sync: Arc<AsyncMutex<FlowSync>>,
}

#[derive(Default)]
struct FlowSync {
    // Keep affected IDs until we can check their current owners in the DB.
    wan_ids: BTreeSet<u32>,
    retry: Option<AbortHandle>,
}

fn coalesce_wan_configs(configs: &mut Vec<FlowConfig>) {
    // Legacy UUIDs can share a selector. Keep one enabled owner, or one
    // clear if all are disabled. UUID breaks ties independently of DB order.
    configs.sort_unstable_by_key(|config| (config.flow_id, !config.enable, config.id));
    configs.dedup_by_key(|config| config.flow_id);
}

impl FlowRuleService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        dns_events_tx: mpsc::Sender<DnsEvent>,
        route_service: IpRouteService,
        device_reader: EnrolledDeviceEventReader,
        mut wan_changes: WanChangeEventReader,
        dst_ip_rules: DstIpRuleService,
    ) -> Self {
        let store = store_provider.flow_rule_store();
        let result = Self {
            store,
            dns_events_tx,
            route_service,
            dst_ip_rules,
            sync: Arc::default(),
        };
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
        self.reconcile_flows(BTreeSet::new()).await;
    }

    async fn reconcile_flows(&self, wan_ids: BTreeSet<u32>) {
        // Serialize from before the DB snapshot through the last map write.
        // A successful foreground pass supersedes any outstanding retry.
        let mut sync = self.sync.lock().await;
        sync.wan_ids.extend(wan_ids);
        if let Err(error) = self.try_reconcile_flows(&mut sync).await {
            tracing::error!(%error, "failed to reconcile flows, retrying");
            sync.retry.get_or_insert_with(|| self.retry_flows());
        } else if let Some(retry) = sync.retry.take() {
            retry.abort();
        }
    }

    fn retry_flows(&self) -> AbortHandle {
        let service = self.clone();
        spawn_task(task_label::task::FLOW_RULE_OBSERVER, async move {
            let mut delay = RETRY_INITIAL;
            loop {
                tokio::time::sleep(delay).await;
                let mut sync = service.sync.lock().await;
                match service.try_reconcile_flows(&mut sync).await {
                    Ok(()) => {
                        sync.retry = None;
                        return;
                    }
                    Err(error) => {
                        delay = (delay * 2).min(RETRY_MAX);
                        tracing::warn!(%error, ?delay, "retrying flow reconciliation");
                    }
                }
            }
        })
        .abort_handle()
    }

    async fn try_reconcile_flows(&self, sync: &mut FlowSync) -> anyhow::Result<()> {
        let matches = self.try_refresh_flow_matches().await;
        if let Some(&id) = sync.wan_ids.first() {
            // A deletion can finish building marks after a replacement already
            // published. Never clear its selectors based on that old event.
            let mut configs = if sync.wan_ids.len() == 1 {
                self.list_flow_configs(id).await?
            } else {
                let mut configs = self.store.list().await?;
                configs.retain(|config| sync.wan_ids.contains(&config.flow_id));
                configs
            };
            coalesce_wan_configs(&mut configs);
            if !configs.is_empty() {
                self.route_service.sync_flow_wan_targets(&configs).await;
                for config in configs {
                    sync.wan_ids.remove(&config.flow_id);
                }
            }
            for &id in &sync.wan_ids {
                self.route_service.clear_flow_wan_targets(id).await;
            }
            sync.wan_ids.clear();
        }
        matches
    }

    async fn try_refresh_flow_matches(&self) -> anyhow::Result<()> {
        let mut runtime_configs = self.store.list_runtime_configs().await?;
        // Reuse must not expose the previous owner's marks if the first
        // replacement also failed. Device observer syncs obey the same guard.
        runtime_configs.retain(|config| !self.dst_ip_rules.cleanup_pending(config.flow_id));
        self.dst_ip_rules
            .dataplane
            .try_sync_flow_matches(&runtime_configs)
            .map_err(anyhow::Error::msg)
    }

    /// Recompute every flow's WAN target selectors from the current store
    /// contents against the route service's WAN state.
    async fn sync_all_flow_wan_targets(&self) {
        let _sync = self.sync.lock().await;
        let mut configs = self.store.list().await.unwrap_or_else(|error| {
            tracing::error!("failed to load flow configs for wan target sync: {error:?}");
            Vec::new()
        });
        coalesce_wan_configs(&mut configs);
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
        // A newly assigned ID may still have a failed cleanup pending. Replace
        // its IP and L4 state before exposing the new flow's entry matches.
        let assigned: BTreeSet<_> = changes
            .iter()
            .filter_map(|change| {
                let id = change.new.flow_id;
                change.old.as_ref().is_none_or(|old| old.flow_id != id).then_some(id)
            })
            .collect();
        let wan_ids = changes.into_iter().map(|change| change.new.flow_id).collect();
        let updates = self.dst_ip_rules.begin_reused_flows(assigned);
        let service = self.clone();
        spawn_task(task_label::task::FLOW_RULE_OBSERVER, async move {
            service.dst_ip_rules.refresh_updates(updates).await;
            service.reconcile_flows(wan_ids).await;
        })
        .await
        .expect("flow update task failed");
    }

    async fn notify_deleted(&self, old: Self::Config) {
        let flow_id = old.flow_id;
        // Register the pending cleanup before yielding. The task owns both
        // the publication and the waiter even if the request is cancelled.
        let (update, ready) = self.dst_ip_rules.begin_cleanup(flow_id);
        let service = self.clone();
        spawn_task(task_label::task::FLOW_RULE_OBSERVER, async move {
            if !service.dst_ip_rules.refresh_updates([(flow_id, update)]).await {
                let observer = service.clone();
                spawn_task(task_label::task::FLOW_RULE_OBSERVER, async move {
                    if ready.await.is_ok() {
                        observer.refresh_flow_matches().await;
                    }
                });
            }
            service.reconcile_flows(BTreeSet::from([flow_id])).await;
            let _ =
                service.dns_events_tx.send(DnsEvent::RulesChanged { flow_id: Some(flow_id) }).await;
        })
        .await
        .expect("flow deletion task failed");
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
        LanRouteInfo, RouteOwner, RouteTargetInfo, WanRouteTarget,
        dataplane::{PublishError, PublishOutcome, WanTargetBatch, WanTargetCandidate},
    };
    use landscape_database::provider::LandscapeDBServiceProvider;
    use tokio::sync::mpsc;
    use uuid::Uuid;

    use super::*;
    use crate::flow::dst_ip_rule_service::tests::{RecordingDataplane, flow};

    #[derive(Default)]
    struct RecordingRouteDataplane {
        batches: Mutex<Vec<WanTargetBatch>>,
        slots_v4: Mutex<HashMap<FlowId, Vec<WanTargetCandidate>>>,
        slots_v6: Mutex<HashMap<FlowId, Vec<WanTargetCandidate>>>,
    }

    impl RecordingRouteDataplane {
        fn take_batches(&self) -> Vec<WanTargetBatch> {
            std::mem::take(&mut *self.batches.lock().unwrap())
        }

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

    async fn setup_wan_flows()
    -> (FlowRuleService, Arc<RecordingRouteDataplane>, Arc<RecordingDataplane>) {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let routes = Arc::new(RecordingRouteDataplane::default());
        let route_service = IpRouteService::new(routes.clone());
        let owner = RouteOwner::Netns("replacement".into());
        let (v4, v6) = RouteTargetInfo::new_docker(42, "veth42");
        route_service.insert_ipv4_wan_route(&owner, WanRouteTarget::netns(v4)).await;
        route_service.insert_ipv6_wan_route(&owner, WanRouteTarget::netns(v6)).await;
        let marks = Arc::new(RecordingDataplane::default());
        let dst = DstIpRuleService::new_for_test(&db, marks.clone()).await;
        let events = landscape_common::event::hub::EventHub::new().spawn();
        let flows = FlowRuleService::new(
            db,
            mpsc::channel(1).0,
            route_service,
            events.subscribe_device(),
            events.subscribe_wan_changes(),
            dst,
        )
        .await;
        (flows, routes, marks)
    }

    fn flow_with_wan_target() -> FlowConfig {
        let mut config = flow();
        config.flow_targets.push(WeightedFlowTarget::new(
            FlowTarget::Netns { container_name: "replacement".into() },
            3,
        ));
        config
    }

    #[tokio::test]
    async fn renaming_enabled_flow_keeps_wan_targets_with_disabled_duplicate() {
        let (flows, routes, _) = setup_wan_flows().await;
        routes.take_batches();
        let mut enabled = flows.insert(flow_with_wan_target()).await.unwrap();
        let published = routes.take_batches();
        assert_eq!(routes.target_ifaces_v4(7), [(42, 3)]);
        assert_eq!(routes.target_ifaces_v6(7), [(42, 3)]);

        let disabled = FlowConfig { enable: false, flow_match_rules: vec![], ..flow() };
        flows.store.upsert_unchecked(disabled).await.unwrap();
        enabled.name = "renamed".into();
        let mut enabled = flows.update(enabled).await.unwrap();
        // Check the entire publication: a clear can be hidden by a later
        // unchanged selector in the recording dataplane's final state.
        assert_eq!(routes.take_batches(), published);
        flows.sync_all_flow_wan_targets().await;
        assert_eq!(routes.take_batches(), published);

        enabled.enable = false;
        flows.update(enabled).await.unwrap();
        assert_eq!(routes.take_batches(), [WanTargetBatch::clear(7)]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn superseded_deletion_cannot_clear_replacement_wan_targets() {
        let (flows, routes, marks) = setup_wan_flows().await;
        let old = flows.insert(flow()).await.unwrap();
        let (ready, resume, applied) = marks.pause_next_build();
        let deleting = flows.clone();
        let deletion = tokio::spawn(async move { deleting.delete_or_err(old.id).await.unwrap() });
        tokio::time::timeout(Duration::from_secs(5), ready).await.unwrap().unwrap();

        let new = flows.insert(flow_with_wan_target()).await.unwrap();
        let assert_targets = || {
            assert_eq!(routes.target_ifaces_v4(new.flow_id), [(42, 3)]);
            assert_eq!(routes.target_ifaces_v6(new.flow_id), [(42, 3)]);
        };
        assert_targets();
        resume.send(()).unwrap();
        deletion.await.unwrap();
        assert!(!applied.await.unwrap());
        assert_targets();

        flows.delete_or_err(new.id).await.unwrap();
        assert!(routes.target_ifaces_v4(new.flow_id).is_empty());
        assert!(routes.target_ifaces_v6(new.flow_id).is_empty());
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
        let dst_ip_rules =
            DstIpRuleService::new_for_test(&provider, Arc::new(NoopFlowRuleDataplane)).await;
        let _flow_service = FlowRuleService::new(
            provider,
            dns_tx,
            route_service.clone(),
            events.subscribe_device(),
            events.subscribe_wan_changes(),
            dst_ip_rules,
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
