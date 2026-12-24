use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
    database::store::Change,
    domain::flow::{
        QOS_UNSET, WanIPRuleSource,
        dataplane::{DstMarkUpdate, DstMarkUpdates, FlowRuleDataplane},
        ip_mark::{PortMarkInfo, WanIpRuleConfig},
    },
    domain::geo::GeoFileCacheKey,
    event::dns::DstIpEvent,
};
use landscape_database::{
    dst_ip_rule::repository::DstIpRuleRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::geo::ip_service::GeoIpService;

pub(super) const RETRY_INITIAL: Duration = Duration::from_secs(1);
pub(super) const RETRY_MAX: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct DstIpRuleService {
    store: DstIpRuleRepository,
    geo_ip_service: GeoIpService,
    pub(super) dataplane: Arc<dyn FlowRuleDataplane>,
    updates: Arc<DashMap<u32, DstMarkUpdates>>,
}

impl DstIpRuleService {
    pub async fn new(
        store: LandscapeDBServiceProvider,
        geo_ip_service: GeoIpService,
        mut receiver: broadcast::Receiver<DstIpEvent>,
        dataplane: Arc<dyn FlowRuleDataplane>,
    ) -> Self {
        let store = store.dst_ip_rule_store();
        let dst_ip_rule_service = Self {
            store,
            geo_ip_service,
            dataplane,
            updates: Arc::default(),
        };
        dst_ip_rule_service.apply_loaded_configs().await;

        let dst_ip_rule_service_clone = dst_ip_rule_service.clone();
        spawn_task(task_label::task::FLOW_DST_IP_OBSERVER, async move {
            while let Ok(event) = receiver.recv().await {
                match event {
                    DstIpEvent::GeoIpUpdated { changed_keys } => {
                        tracing::info!(
                            "refresh dst ip rules for {} changed geo key(s)",
                            changed_keys.len()
                        );
                        let configs = match dst_ip_rule_service_clone.list().await {
                            Ok(configs) => configs,
                            Err(error) => {
                                tracing::error!(
                                    "failed to load dst ip rules for geo update: {error:?}"
                                );
                                continue;
                            }
                        };
                        let affected_flows = affected_flow_ids(&configs, &changed_keys);
                        dst_ip_rule_service_clone.refresh_flows(affected_flows).await;
                    }
                }
            }
        });

        dst_ip_rule_service
    }

    #[cfg(test)]
    pub(super) async fn new_for_test(
        db: &LandscapeDBServiceProvider,
        dataplane: Arc<dyn FlowRuleDataplane>,
    ) -> Self {
        let geo = GeoIpService::new_for_test(db.clone()).await;
        Self::new(db.clone(), geo, broadcast::channel(1).1, dataplane).await
    }

    async fn apply_loaded_configs(&self) {
        let configs = match self.list().await {
            Ok(configs) => configs,
            Err(error) => {
                tracing::error!("failed to load dst ip rules: {error:?}");
                Vec::new()
            }
        };
        self.apply_configs(configs).await;
    }

    async fn apply_configs(&self, configs: Vec<WanIpRuleConfig>) {
        self.refresh_flows(configs.into_iter().map(|r| r.flow_id).collect::<BTreeSet<_>>()).await;
    }

    fn updates_for(&self, flow_id: u32) -> DstMarkUpdates {
        self.updates.entry(flow_id).or_default().clone()
    }

    pub(super) fn cleanup_pending(&self, flow_id: u32) -> bool {
        self.updates.get(&flow_id).is_some_and(|slot| slot.cleanup_pending())
    }

    pub(super) fn begin_reused_flows(&self, assigned: BTreeSet<u32>) -> Vec<(u32, DstMarkUpdate)> {
        // A brand new ID has no live maps or builders to supersede.
        assigned
            .into_iter()
            .filter_map(|id| self.updates.get(&id).map(|slot| (id, slot.begin())))
            .collect()
    }

    pub(super) fn begin_cleanup(
        &self,
        flow_id: u32,
    ) -> (DstMarkUpdate, tokio::sync::oneshot::Receiver<()>) {
        self.updates_for(flow_id).begin_cleanup()
    }

    /// List snapshots only select IDs. Even a late notification must read the
    /// current rules *after* taking its generation. Flow deletion cascades to
    /// these rows in the same transaction, so a retry can safely handle reuse.
    async fn refresh_flows(&self, flow_ids: impl IntoIterator<Item = u32>) {
        let updates: Vec<_> = flow_ids
            .into_iter()
            .map(|flow_id| (flow_id, self.updates_for(flow_id).begin()))
            .collect();
        if updates.is_empty() {
            return;
        }
        // begin() cancels the old retry. Transfer the entire committed batch
        // before yielding so dropping the caller only detaches its wait.
        let service = self.clone();
        spawn_task(task_label::task::FLOW_DST_IP_OBSERVER, async move {
            service.refresh_updates(updates).await
        })
        .await
        .expect("destination mark refresh task failed");
    }

    pub(super) async fn refresh_updates(
        &self,
        updates: impl IntoIterator<Item = (u32, DstMarkUpdate)>,
    ) -> bool {
        let mut published = false;
        for (flow_id, update) in updates {
            match self.try_refresh(flow_id, &update).await {
                Ok(applied) => published |= applied,
                Err(error) => {
                    tracing::error!(flow_id, %error, "failed to refresh destination marks, retrying");
                    self.retry_flow(flow_id, update);
                }
            }
        }
        if published {
            self.dataplane.invalidate_lan_cache();
        }
        published
    }

    async fn try_refresh(&self, flow_id: u32, update: &DstMarkUpdate) -> anyhow::Result<bool> {
        let mut rules = self.list_flow_configs(flow_id).await?;
        rules.retain(|rule| rule.enable);
        rules.sort_by_key(|rule| rule.index);
        let ports = extract_port_marks(&rules);
        let ips = self.geo_ip_service.convert_config_to_runtime_rule(rules).await?;
        self.dataplane
            .try_set_dst_marks_if_current(flow_id, ips, ports, update)
            // Packets can cache a temporary verdict between a partial swap
            // and rollback, even when the rollback itself succeeds.
            .inspect_err(|_| self.dataplane.invalidate_lan_cache())
            .map_err(anyhow::Error::msg)
    }

    fn retry_flow(&self, flow_id: u32, update: DstMarkUpdate) {
        let service = self.clone();
        spawn_task(task_label::task::FLOW_DST_IP_OBSERVER, async move {
            let mut delay = RETRY_INITIAL;
            loop {
                tokio::select! {
                    _ = update.superseded() => return,
                    _ = tokio::time::sleep(delay) => {}
                }
                match service.try_refresh(flow_id, &update).await {
                    Ok(applied) => {
                        if applied {
                            service.dataplane.invalidate_lan_cache();
                        }
                        return;
                    }
                    Err(error) => {
                        delay = (delay * 2).min(RETRY_MAX);
                        tracing::warn!(flow_id, %error, ?delay, "retrying destination marks");
                    }
                }
            }
        });
    }
}

impl ConfigStoreFlowController for DstIpRuleService {}

#[async_trait::async_trait]
impl ConfigStoreController for DstIpRuleService {
    type Id = Uuid;

    type Config = WanIpRuleConfig;

    type Store = DstIpRuleRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::domain::flow::ip_mark::DstIpRuleConfigError::NotFound(id).into()
    }

    async fn notify_changed(&self, changes: Vec<Change<Self::Config>>) {
        let mut affected_flows = BTreeSet::new();
        for change in &changes {
            affected_flows.insert(change.new.flow_id);
            if let Some(old) = &change.old {
                affected_flows.insert(old.flow_id);
            }
        }
        self.refresh_flows(affected_flows).await;
    }

    async fn notify_deleted(&self, old: Self::Config) {
        self.refresh_flows([old.flow_id]).await;
    }
}

fn affected_flow_ids(
    configs: &[WanIpRuleConfig],
    changed_keys: &HashSet<GeoFileCacheKey>,
) -> HashSet<u32> {
    configs
        .iter()
        .filter(|rule| rule.enable && rule_references_changed_geo(rule, changed_keys))
        .map(|rule| rule.flow_id)
        .collect()
}

fn rule_references_changed_geo(
    rule: &WanIpRuleConfig,
    changed_keys: &HashSet<GeoFileCacheKey>,
) -> bool {
    rule.source.iter().any(|source| match source {
        WanIPRuleSource::GeoKey(key) => {
            changed_keys.iter().any(|changed| key.matches_file_cache_key(changed))
        }
        WanIPRuleSource::Config(_) | WanIPRuleSource::Port(_) => false,
    })
}

fn extract_port_marks(enabled_rules: &[WanIpRuleConfig]) -> Vec<PortMarkInfo> {
    let mut ports = Vec::new();
    for config in enabled_rules {
        let priority = u16::try_from(config.index).unwrap_or(u16::MAX - 1);
        let mark = config.mark;
        let qos = config.qos.map_or(QOS_UNSET, |q| q.minor());
        for src in &config.source {
            if let WanIPRuleSource::Port(p) = src {
                ports.push(PortMarkInfo {
                    mark,
                    protocol: p.protocol,
                    start_port: p.start_port,
                    end_port: p.end_port,
                    priority,
                    qos,
                });
            }
        }
    }
    ports.sort_by_key(|info| {
        (info.priority, info.start_port, info.end_port, info.protocol.to_ipproto())
    });
    let mut seen = HashSet::with_capacity(ports.len());
    ports.retain(|info| seen.insert((info.protocol, info.start_port, info.end_port)));
    ports
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::HashSet;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use landscape_common::{
        database::{controller::ConfigStoreController, store::ConfigStore},
        domain::flow::{
            FlowConfig, FlowEntryMatchMode, FlowEntryRule, IpConfig, IpMarkInfo, L4ProtoMatch,
            PortMarkInfo, PortRuleConfig, RuntimeFlowConfig, WanIPRuleSource,
            dataplane::{DstMarkUpdate, FlowRuleDataplane},
            mark::{FlowMark, FlowMarkAction},
        },
        domain::geo::{GeoConfigKey, GeoFileCacheKey},
        event::hub::EventHub,
    };
    use landscape_database::{provider::LandscapeDBServiceProvider, repository::Repository};
    use sea_orm::TransactionTrait;
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::{Duration, timeout};
    use uuid::Uuid;

    use super::{DstIpRuleService, WanIpRuleConfig, affected_flow_ids, extract_port_marks};
    use crate::flow::rule_service::FlowRuleService;

    fn geo_key(key: &str) -> GeoConfigKey {
        GeoConfigKey {
            name: "geoip".to_string(),
            key: key.to_string(),
            inverse: false,
            attribute_key: None,
        }
    }

    fn rule(flow_id: u32, enable: bool, source: Vec<WanIPRuleSource>) -> WanIpRuleConfig {
        WanIpRuleConfig {
            id: Uuid::new_v4(),
            name: None,
            index: 0,
            enable,
            mark: FlowMark::default(),
            qos: None,
            source,
            remark: String::new(),
            flow_id,
            override_dns: false,
            update_at: 0.0,
        }
    }

    #[test]
    fn only_flows_referencing_changed_geo_keys_are_selected() {
        let configs = vec![
            rule(1, true, vec![WanIPRuleSource::GeoKey(geo_key("CN"))]),
            rule(2, true, vec![WanIPRuleSource::GeoKey(geo_key("US"))]),
            rule(
                3,
                true,
                vec![WanIPRuleSource::Config(IpConfig {
                    ip: "192.0.2.1".parse().unwrap(),
                    prefix: 24,
                })],
            ),
            rule(4, false, vec![WanIPRuleSource::GeoKey(geo_key("CN"))]),
        ];
        let changed =
            HashSet::from([GeoFileCacheKey { name: "geoip".to_string(), key: "cn".to_string() }]);

        assert_eq!(affected_flow_ids(&configs, &changed), HashSet::from([1]));
    }

    #[test]
    fn port_rules_are_ignored_for_geo_refresh_and_sorted_by_priority_and_port() {
        let mut r_low_prio = rule(
            0,
            true,
            vec![
                WanIPRuleSource::Port(PortRuleConfig {
                    protocol: L4ProtoMatch::Udp,
                    start_port: 3478,
                    end_port: 3480,
                }),
                // Duplicate of higher-priority TCP 8080 rule (non-adjacent after sorting):
                // must be deduplicated so the higher-priority rule wins.
                WanIPRuleSource::Port(PortRuleConfig {
                    protocol: L4ProtoMatch::Tcp,
                    start_port: 8080,
                    end_port: 8080,
                }),
            ],
        );
        r_low_prio.index = 200;
        r_low_prio.mark = FlowMark::new(FlowMarkAction::KeepGoing, 0, true);

        let mut r_high_prio = rule(
            0,
            true,
            vec![
                WanIPRuleSource::Port(PortRuleConfig {
                    protocol: L4ProtoMatch::Tcp,
                    start_port: 65499,
                    end_port: 65499,
                }),
                WanIPRuleSource::Port(PortRuleConfig {
                    protocol: L4ProtoMatch::Tcp,
                    start_port: 8080,
                    end_port: 8080,
                }),
            ],
        );
        r_high_prio.index = 10;
        r_high_prio.mark = FlowMark::new(FlowMarkAction::Redirect, 5, false);

        let changed =
            HashSet::from([GeoFileCacheKey { name: "geoip".to_string(), key: "cn".to_string() }]);
        assert!(affected_flow_ids(&[r_low_prio.clone(), r_high_prio.clone()], &changed).is_empty());

        let marks = extract_port_marks(&[r_low_prio, r_high_prio]);
        assert_eq!(marks.len(), 3);
        assert_eq!(
            (marks[0].priority, marks[0].start_port, marks[0].protocol, marks[0].mark),
            (10, 8080, L4ProtoMatch::Tcp, FlowMark::new(FlowMarkAction::Redirect, 5, false))
        );
        assert_eq!(
            (marks[1].priority, marks[1].start_port, marks[1].protocol),
            (10, 65499, L4ProtoMatch::Tcp)
        );
        assert_eq!(
            (marks[2].priority, marks[2].start_port, marks[2].protocol),
            (200, 3478, L4ProtoMatch::Udp)
        );
    }

    struct Pause {
        ready: oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
        finished: oneshot::Sender<bool>,
    }

    #[derive(Default)]
    pub struct RecordingDataplane {
        live: Mutex<(Vec<IpMarkInfo>, Vec<PortMarkInfo>)>,
        invalidations: AtomicUsize,
        invalidated: tokio::sync::Notify,
        fail_next: AtomicBool,
        rollback_next: AtomicBool,
        pause: Mutex<Option<Pause>>,
        active: AtomicBool,
        fail_activation: AtomicBool,
        activation_failed: tokio::sync::Notify,
        synced: tokio::sync::Notify,
    }

    impl RecordingDataplane {
        pub fn pause_next_build(
            &self,
        ) -> (oneshot::Receiver<()>, std::sync::mpsc::Sender<()>, oneshot::Receiver<bool>) {
            let (ready, started) = oneshot::channel();
            let (resume, release) = std::sync::mpsc::channel();
            let (finished, applied) = oneshot::channel();
            *self.pause.lock().unwrap() = Some(Pause { ready, release, finished });
            (started, resume, applied)
        }

        fn assert_live(&self, expected: Option<FlowMark>) {
            let (ips, ports) = &*self.live.lock().unwrap();
            let marks: Vec<_> = expected.into_iter().collect();
            assert_eq!(ips.iter().map(|m| m.mark).collect::<Vec<_>>(), marks);
            assert_eq!(ports.iter().map(|m| m.mark).collect::<Vec<_>>(), marks);
        }

        async fn wait_for_active(&self, expected: bool) {
            timeout(Duration::from_secs(5), async {
                while self.active.load(Ordering::SeqCst) != expected {
                    self.synced.notified().await;
                }
            })
            .await
            .unwrap();
        }
    }

    impl FlowRuleDataplane for RecordingDataplane {
        fn sync_flow_matches(&self, configs: &[RuntimeFlowConfig]) {
            let active = configs.iter().any(|c| c.flow_id == 7 && !c.flow_match_rules.is_empty());
            self.active.store(active, Ordering::SeqCst);
            self.synced.notify_one();
        }

        fn try_sync_flow_matches(&self, configs: &[RuntimeFlowConfig]) -> Result<(), String> {
            if configs.iter().any(|c| c.flow_id == 7)
                && self.fail_activation.swap(false, Ordering::SeqCst)
            {
                self.activation_failed.notify_one();
                return Err("injected match map failure".into());
            }
            self.sync_flow_matches(configs);
            Ok(())
        }

        fn set_dst_ip_marks(&self, _: u32, _: Vec<IpMarkInfo>) {
            panic!("refresh must use the fallible combined update");
        }

        fn set_dst_port_marks(&self, _: u32, _: Vec<PortMarkInfo>) {
            panic!("failed IP refresh would clear the live port rules");
        }

        fn try_set_dst_marks(
            &self,
            _: u32,
            ips: Vec<IpMarkInfo>,
            ports: Vec<PortMarkInfo>,
        ) -> Result<(), String> {
            let mut live = self.live.lock().unwrap();
            let previous = std::mem::replace(&mut live.0, ips);
            if self.rollback_next.swap(false, Ordering::SeqCst) {
                live.0 = previous;
                return Err("injected L4 failure after IP publication, rolled back".into());
            }
            live.1 = ports;
            Ok(())
        }

        fn try_set_dst_marks_if_current(
            &self,
            flow_id: u32,
            ips: Vec<IpMarkInfo>,
            ports: Vec<PortMarkInfo>,
            update: &DstMarkUpdate,
        ) -> Result<bool, String> {
            if self.fail_next.swap(false, Ordering::SeqCst) {
                return Err("injected IP publication failure".into());
            }
            // Pause after building the candidate, outside the publication lock.
            let pause = self.pause.lock().unwrap().take();
            let finished = pause.map(|pause| {
                pause.ready.send(()).unwrap();
                tokio::task::block_in_place(|| {
                    pause.release.recv_timeout(Duration::from_secs(5)).unwrap()
                });
                pause.finished
            });
            let applied =
                update.publish_if_current(|| self.try_set_dst_marks(flow_id, ips, ports))?;
            if let Some(finished) = finished {
                finished.send(applied).unwrap();
            }
            Ok(applied)
        }

        fn invalidate_lan_cache(&self) {
            self.invalidations.fetch_add(1, Ordering::Relaxed);
            self.invalidated.notify_one();
        }
    }

    pub fn flow() -> FlowConfig {
        FlowConfig {
            id: Uuid::new_v4(),
            enable: true,
            flow_id: 7,
            flow_match_rules: vec![FlowEntryRule {
                mode: FlowEntryMatchMode::Ip { ip: "192.0.2.7".parse().unwrap(), prefix_len: 32 },
                qos: None,
            }],
            flow_targets: vec![],
            balance_mode: Default::default(),
            name: "test".into(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    async fn setup()
    -> (FlowRuleService, DstIpRuleService, Arc<RecordingDataplane>, Uuid, WanIpRuleConfig) {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let dp = Arc::new(RecordingDataplane::default());
        let dst = DstIpRuleService::new_for_test(&db, dp.clone()).await;
        let events = EventHub::new().spawn();
        let flows = FlowRuleService::new(
            db,
            mpsc::channel(1).0,
            landscape_core::route::test_used_ip_route(),
            events.subscribe_device(),
            events.subscribe_wan_changes(),
            dst.clone(),
        )
        .await;
        let id = flows.insert(flow()).await.unwrap().id;
        let rule = dst
            .insert(rule(
                7,
                true,
                vec![
                    WanIPRuleSource::GeoKey(geo_key("MISSING")),
                    WanIPRuleSource::Config(IpConfig {
                        ip: "198.51.100.0".parse().unwrap(),
                        prefix: 24,
                    }),
                    WanIPRuleSource::Port(PortRuleConfig {
                        protocol: L4ProtoMatch::Tcp,
                        start_port: 443,
                        end_port: 443,
                    }),
                ],
            ))
            .await
            .unwrap();
        dp.assert_live(Some(rule.mark));
        (flows, dst, dp, id, rule)
    }

    #[tokio::test]
    async fn failed_ip_refresh_does_not_issue_a_separate_port_update() {
        let (_, dst, dp, _, rule) = setup().await;
        dp.fail_next.store(true, Ordering::SeqCst);
        dst.delete_or_err(rule.id).await.unwrap();
        assert!(!dp.fail_next.load(Ordering::SeqCst));
        dp.assert_live(Some(rule.mark));
    }

    #[tokio::test]
    async fn partial_publication_invalidates_lan_after_rollback_and_failed_retry() {
        let (_, dst, dp, _, rule) = setup().await;
        let before = dp.invalidations.load(Ordering::Relaxed);
        dp.rollback_next.store(true, Ordering::SeqCst);
        dst.delete_or_err(rule.id).await.unwrap();
        dp.assert_live(Some(rule.mark));
        assert_eq!(dp.invalidations.load(Ordering::Relaxed), before + 1);

        dp.rollback_next.store(true, Ordering::SeqCst);
        timeout(Duration::from_secs(5), async {
            while dp.invalidations.load(Ordering::Relaxed) == before + 1 {
                dp.invalidated.notified().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(dp.invalidations.load(Ordering::Relaxed), before + 2);
        dp.assert_live(Some(rule.mark));
    }

    #[tokio::test]
    async fn dropping_refresh_during_db_read_preserves_pending_cleanup_and_retry() {
        let (_, dst, dp, _, rule) = setup().await;
        let deleted = dst.get_store().delete_and_get(rule.id).await.unwrap().unwrap();
        let (previous, ready) = dst.begin_cleanup(7);
        // Hold the only SQLite connection until the caller has dropped its
        // notification future after superseding the old generation.
        let gate = dst.store.db().begin().await.unwrap();
        dp.fail_next.store(true, Ordering::SeqCst);
        tokio::select! {
            _ = dst.notify_deleted(deleted) => panic!("DB read should be blocked"),
            _ = previous.superseded() => {}
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("generation was not superseded"),
        }
        assert!(dst.cleanup_pending(7));
        gate.commit().await.unwrap();
        timeout(Duration::from_secs(5), ready).await.unwrap().unwrap();
        assert!(!dst.cleanup_pending(7));
        dp.assert_live(None);
    }

    #[tokio::test]
    async fn dropping_flow_deletion_during_cleanup_still_removes_marks_and_matches() {
        let (flows, dst, dp, id, _) = setup().await;
        let deleted = flows.get_store().delete_and_get(id).await.unwrap().unwrap();
        let previous = dst.updates_for(7).begin();
        let gate = dst.store.db().begin().await.unwrap();
        tokio::select! {
            _ = flows.notify_deleted(deleted) => panic!("cleanup should be blocked"),
            _ = previous.superseded() => {}
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("cleanup did not start"),
        }
        assert!(dst.cleanup_pending(7));
        gate.commit().await.unwrap();
        dp.wait_for_active(false).await;
        assert!(!dst.cleanup_pending(7));
        dp.assert_live(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delayed_refresh_cannot_overwrite_a_newer_edit() {
        let (_, dst, dp, _, mut original) = setup().await;
        let (ready, resume, applied) = dp.pause_next_build();
        let old = dst.clone();
        let stale_snapshot = vec![original.clone()];
        let refresh = tokio::spawn(async move { old.apply_loaded_configs().await });
        timeout(Duration::from_secs(5), ready).await.unwrap().unwrap();

        original.mark = FlowMark::new(FlowMarkAction::Drop, 0, false);
        let edited = dst.update(original).await.unwrap();
        dp.assert_live(Some(edited.mark));
        resume.send(()).unwrap();
        refresh.await.unwrap();
        assert!(!applied.await.unwrap());
        dp.assert_live(Some(edited.mark));
        // A list read that finished late must not re-use its old rules either.
        dst.apply_configs(stale_snapshot).await;
        dp.assert_live(Some(edited.mark));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delayed_refresh_cannot_reinstall_a_deleted_flow() {
        let (flows, dst, dp, id, original) = setup().await;
        let (ready, resume, applied) = dp.pause_next_build();
        let old = dst.clone();
        let refresh = tokio::spawn(async move { old.apply_loaded_configs().await });
        timeout(Duration::from_secs(5), ready).await.unwrap().unwrap();

        flows.delete_or_err(id).await.unwrap();
        dp.assert_live(None);
        resume.send(()).unwrap();
        refresh.await.unwrap();
        assert!(!applied.await.unwrap());
        dp.assert_live(None);
        dst.apply_configs(vec![original]).await;
        dp.assert_live(None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_delete_retries_and_reuse_supersedes_an_in_flight_cleanup() {
        for reuse_before_retry_finishes in [false, true] {
            let (flows, dst, dp, id, mut rule) = setup().await;
            let (ready, resume, applied) = dp.pause_next_build();
            dp.fail_next.store(true, Ordering::SeqCst);
            flows.delete_or_err(id).await.unwrap();
            dp.assert_live(Some(rule.mark));
            timeout(Duration::from_secs(5), ready).await.unwrap().unwrap();

            let finish_retry = async {
                resume.send(()).unwrap();
                applied.await.unwrap()
            };
            tokio::pin!(finish_retry);
            if !reuse_before_retry_finishes {
                assert!(finish_retry.as_mut().await);
                dp.assert_live(None);
            }
            flows.insert(flow()).await.unwrap();
            dp.assert_live(None);
            rule.id = Uuid::new_v4();
            rule.mark = FlowMark::new(FlowMarkAction::Redirect, 5, false);
            let new = dst.insert(rule).await.unwrap();
            if reuse_before_retry_finishes {
                assert!(!finish_retry.await);
            }
            dp.assert_live(Some(new.mark));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reused_flow_waits_for_successful_publication_when_replacement_also_fails() {
        let (flows, _dst, dp, id, rule) = setup().await;
        assert!(dp.active.load(Ordering::SeqCst));
        let (ready, resume, applied) = dp.pause_next_build();
        dp.fail_next.store(true, Ordering::SeqCst);
        flows.delete_or_err(id).await.unwrap();
        timeout(Duration::from_secs(5), ready).await.unwrap().unwrap();

        dp.fail_next.store(true, Ordering::SeqCst);
        flows.insert(flow()).await.unwrap();
        flows.refresh_flow_matches().await;
        dp.assert_live(Some(rule.mark));
        assert!(!dp.active.load(Ordering::SeqCst));
        resume.send(()).unwrap();
        assert!(!applied.await.unwrap());

        dp.wait_for_active(true).await;
        dp.assert_live(None);
    }

    #[tokio::test]
    async fn deferred_reactivation_retries_match_map_failure_without_another_event() {
        let (flows, dst, dp, id, _) = setup().await;
        dp.fail_next.store(true, Ordering::SeqCst);
        flows.delete_or_err(id).await.unwrap();
        dp.fail_next.store(true, Ordering::SeqCst);
        flows.insert(flow()).await.unwrap();
        assert!(dst.cleanup_pending(7));
        assert!(!dp.active.load(Ordering::SeqCst));

        dp.fail_activation.store(true, Ordering::SeqCst);
        timeout(Duration::from_secs(5), dp.activation_failed.notified()).await.unwrap();
        assert!(!dst.cleanup_pending(7));
        assert!(!dp.active.load(Ordering::SeqCst));
        dp.wait_for_active(true).await;
        dp.assert_live(None);
    }

    #[tokio::test]
    async fn batch_upsert_cidr_preserves_existing_port_rules_on_same_flow() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let dp = Arc::new(RecordingDataplane::default());
        let svc = DstIpRuleService::new_for_test(&db, dp.clone()).await;

        let mut port_rule = rule(
            0,
            true,
            vec![WanIPRuleSource::Port(PortRuleConfig {
                protocol: L4ProtoMatch::Udp,
                start_port: 443,
                end_port: 443,
            })],
        );
        port_rule.index = 50;
        port_rule.mark = FlowMark::new(FlowMarkAction::Drop, 0, false);
        svc.insert(port_rule).await.unwrap();

        let mut cidr_a = rule(
            0,
            true,
            vec![WanIPRuleSource::Config(IpConfig {
                ip: "198.51.100.0".parse().unwrap(),
                prefix: 24,
            })],
        );
        cidr_a.index = 100;
        cidr_a.mark = FlowMark::new(FlowMarkAction::Redirect, 5, false);

        let mut cidr_b = rule(
            0,
            true,
            vec![WanIPRuleSource::Config(IpConfig {
                ip: "203.0.113.0".parse().unwrap(),
                prefix: 24,
            })],
        );
        cidr_b.index = 101;
        cidr_b.mark = FlowMark::new(FlowMarkAction::Redirect, 6, false);

        let inv_before = dp.invalidations.load(Ordering::Relaxed);
        svc.insert_many(vec![cidr_a, cidr_b]).await.unwrap();

        let (ips, ports) = &*dp.live.lock().unwrap();
        assert_eq!(ports.len(), 1, "batch CIDR upsert must not wipe existing L4 port rules");
        assert_eq!(
            (ports[0].protocol, ports[0].start_port, ports[0].end_port, ports[0].mark),
            (L4ProtoMatch::Udp, 443, 443, FlowMark::new(FlowMarkAction::Drop, 0, false))
        );
        assert_eq!(ips.len(), 2, "both batch CIDR rules must be applied");
        assert_eq!(
            dp.invalidations.load(Ordering::Relaxed),
            inv_before + 1,
            "batch notify_changed must invalidate LAN cache once"
        );
    }
}
