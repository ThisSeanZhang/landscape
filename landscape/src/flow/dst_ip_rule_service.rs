use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
    database::error::DbError,
    database::store::Change,
    domain::flow::{
        QOS_UNSET, WanIPRuleSource,
        dataplane::FlowRuleDataplane,
        ip_mark::{PortMarkInfo, WanIpRuleConfig},
    },
    domain::geo::GeoFileCacheKey,
    event::dns::DstIpEvent,
};
use landscape_database::{
    dst_ip_rule::repository::DstIpRuleRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::{Mutex, Notify, broadcast};
use uuid::Uuid;

use crate::config_service::{observe_geo_changes, request_on_failure};
use crate::geo::ip_service::{GeoIpReader, GeoIpService};

/// The Flow controller cascade-deletes destination rules without going through
/// their controller. Serialize that clear with destination reads and writes.
#[derive(Default)]
pub struct DstIpPublication {
    published_flows: Mutex<HashSet<u32>>,
    resync: Notify,
}

impl DstIpPublication {
    pub(super) async fn clear_flow(&self, id: u32, dataplane: &dyn FlowRuleDataplane) {
        let mut published = match self.published_flows.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // Cancel a slow observer read. A concurrent controller read is
                // bounded by refresh_now and must finish before this clear.
                self.resync.notify_one();
                self.published_flows.lock().await
            }
        };
        published.remove(&id);
        dataplane.set_dst_ip_marks(id, vec![]);
        dataplane.set_dst_port_marks(id, vec![]);
        dataplane.invalidate_lan_cache();
    }
}

/// A later GeoIP read can fail or be cancelled after earlier flows were
/// published. Keep a single invalidation per batch, including on early drop.
struct InvalidateLanCache<'a>(&'a dyn FlowRuleDataplane);

impl Drop for InvalidateLanCache<'_> {
    fn drop(&mut self) {
        self.0.invalidate_lan_cache();
    }
}

#[derive(Clone)]
pub struct DstIpRuleService {
    store: DstIpRuleRepository,
    publication: Arc<DstIpPublication>,
    geo_ip: GeoIpReader,
    dataplane: Arc<dyn FlowRuleDataplane>,
}

impl DstIpRuleService {
    pub async fn new(
        store: LandscapeDBServiceProvider,
        geo_ip_service: GeoIpService,
        receiver: broadcast::Receiver<DstIpEvent>,
        dataplane: Arc<dyn FlowRuleDataplane>,
        publication: Arc<DstIpPublication>,
    ) -> Self {
        let store = store.dst_ip_rule_store();
        let service = Self {
            store,
            geo_ip: geo_ip_service.reader(),
            dataplane,
            publication,
        };
        let observer = task_label::task::FLOW_DST_IP_OBSERVER;
        service.refresh_now(service.apply_loaded_configs(None)).await;

        let this = service.clone();
        spawn_task(observer, async move {
            observe_geo_changes(receiver, observer, &this.publication.resync, |keys| {
                this.apply_loaded_configs(keys)
            })
            .await;
        });
        service
    }

    // Bound synchronous reads during bootstrap and config edits. The observer
    // reloads current rules on any failure, including a timeout.
    async fn refresh_now(&self, refresh: impl Future<Output = Result<(), DbError>>) {
        let result = tokio::time::timeout(Duration::from_secs(5), refresh)
            .await
            .unwrap_or_else(|error| Err(DbError::database(error)));
        request_on_failure(
            task_label::task::FLOW_DST_IP_OBSERVER,
            &self.publication.resync,
            result,
        );
    }

    async fn apply_loaded_configs(
        &self,
        keys: Option<HashSet<GeoFileCacheKey>>,
    ) -> Result<(), DbError> {
        let mut published = self.publication.published_flows.lock().await;
        let configs = self.list().await?;
        let mut rule_map: HashMap<u32, Vec<WanIpRuleConfig>> = HashMap::new();
        let affected = keys.as_ref().map(|keys| affected_flow_ids(&configs, keys));
        if affected.is_none() {
            // Include the last rule of a deleted flow if its notification failed.
            for &id in published.iter() {
                rule_map.entry(id).or_default();
            }
        }
        for rule in configs {
            if affected.as_ref().is_none_or(|ids| ids.contains(&rule.flow_id)) {
                rule_map.entry(rule.flow_id).or_default().push(rule);
            }
        }
        self.publish_flows(&mut published, rule_map).await
    }

    async fn refresh_flows(&self, ids: BTreeSet<u32>) -> Result<(), DbError> {
        let mut published = self.publication.published_flows.lock().await;
        let mut rule_map = HashMap::new();
        for id in ids {
            rule_map.insert(id, self.list_flow_configs(id).await?);
        }
        self.publish_flows(&mut published, rule_map).await
    }

    async fn publish_flows(
        &self,
        published: &mut HashSet<u32>,
        rule_map: impl IntoIterator<Item = (u32, Vec<WanIpRuleConfig>)>,
    ) -> Result<(), DbError> {
        let mut invalidate = None;
        for (id, mut rules) in rule_map {
            let deleted = rules.is_empty();
            rules.retain(|rule| rule.enable);
            rules.sort_by_key(|rule| rule.index);
            tracing::info!("[flow_id: {id}] update dst ip rules: {rules:?}");
            let ports = extract_port_marks(&rules);
            let ips = self.geo_ip.convert_config_to_runtime_rule(rules).await?;
            invalidate.get_or_insert_with(|| InvalidateLanCache(self.dataplane.as_ref()));
            self.dataplane.set_dst_ip_marks(id, ips);
            self.dataplane.set_dst_port_marks(id, ports);
            if deleted {
                published.remove(&id);
            } else {
                published.insert(id);
            }
        }
        Ok(())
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
        self.refresh_now(self.refresh_flows(affected_flows)).await;
    }

    async fn notify_deleted(&self, old: Self::Config) {
        self.refresh_now(self.refresh_flows(BTreeSet::from([old.flow_id]))).await;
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
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex as StdMutex};

    use landscape_common::{
        database::{controller::ConfigStoreController, store::InternalConfigStore},
        domain::flow::{
            IpConfig, L4ProtoMatch, PortRuleConfig, RuntimeFlowConfig, WanIPRuleSource,
            dataplane::FlowRuleDataplane,
            ip_mark::{IpMarkInfo, PortMarkInfo},
            mark::{FlowMark, FlowMarkAction},
        },
        domain::geo::{GeoConfigKey, GeoFileCacheKey},
        event::dns::DstIpEvent,
    };
    use landscape_database::{
        dst_ip_rule::repository::DstIpRuleRepository, provider::LandscapeDBServiceProvider,
    };
    use tokio::{
        sync::{broadcast, mpsc},
        time::{Duration, timeout},
    };
    use uuid::Uuid;

    use super::{DstIpRuleService, WanIpRuleConfig, affected_flow_ids, extract_port_marks};
    use crate::config_service::observe_geo_changes;
    use crate::geo::ip_service::{GeoIpReader, GeoIpService};

    #[derive(Default)]
    struct RecordingDataplane {
        ip_marks: StdMutex<HashMap<u32, Vec<IpMarkInfo>>>,
        port_marks: StdMutex<HashMap<u32, Vec<PortMarkInfo>>>,
        invalidations: StdMutex<usize>,
    }

    impl FlowRuleDataplane for RecordingDataplane {
        fn sync_flow_matches(&self, _configs: &[RuntimeFlowConfig]) {}

        fn set_dst_ip_marks(&self, flow_id: u32, ips: Vec<IpMarkInfo>) {
            self.ip_marks.lock().unwrap().insert(flow_id, ips);
        }

        fn set_dst_port_marks(&self, flow_id: u32, ports: Vec<PortMarkInfo>) {
            self.port_marks.lock().unwrap().insert(flow_id, ports);
        }

        fn invalidate_lan_cache(&self) {
            *self.invalidations.lock().unwrap() += 1;
        }
    }

    async fn test_service() -> (
        LandscapeDBServiceProvider,
        sea_orm::sqlx::SqlitePool,
        DstIpRuleService,
        Arc<RecordingDataplane>,
    ) {
        use landscape_core::geo_cache::{GeoCacheDatabase, IpCacheRepository};

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let pool = GeoCacheDatabase::ip_mem().await;
        let dp = Arc::new(RecordingDataplane::default());
        let service = DstIpRuleService {
            store: db.dst_ip_rule_store(),
            publication: Arc::default(),
            geo_ip: GeoIpReader { cache: IpCacheRepository::new(pool.clone()) },
            dataplane: dp.clone(),
        };
        (db, pool, service, dp)
    }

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

    #[tokio::test]
    async fn geo_retry_reloads_rules_after_a_flow_cascade_delete() {
        use crate::flow::rule_service::FlowRuleService;
        use landscape_common::{domain::flow::config::FlowConfig, event::hub::EventHub};
        use landscape_core::geo_cache::IpCidrRow;
        use sea_orm::sqlx::Executor;

        let (db, pool, service, dp) = test_service().await;
        let flow = db
            .flow_rule_store()
            .insert_unchecked(FlowConfig {
                id: Uuid::new_v4(),
                enable: true,
                flow_id: 7,
                flow_match_rules: vec![],
                flow_targets: vec![],
                balance_mode: Default::default(),
                name: "victim".into(),
                remark: String::new(),
                update_at: 0.0,
            })
            .await
            .unwrap()
            .new;
        let events = EventHub::new().spawn();
        let controller = FlowRuleService::new(
            db.clone(),
            mpsc::channel(1).0,
            landscape_core::route::test_used_ip_route(),
            events.subscribe_device(),
            events.subscribe_wan_changes(),
            dp.clone(),
            service.publication.clone(),
        )
        .await;
        let geo = WanIPRuleSource::GeoKey(geo_key("CN"));
        let port = WanIPRuleSource::Port(PortRuleConfig {
            protocol: L4ProtoMatch::Tcp,
            start_port: 80,
            end_port: 80,
        });
        db.dst_ip_rule_store()
            .insert_unchecked(rule(7, true, vec![geo.clone(), port]))
            .await
            .unwrap();
        service
            .geo_ip
            .cache
            .replace_by_name(
                "geoip",
                "CN",
                "v1",
                vec![IpCidrRow::from_ip("192.0.2.0".parse().unwrap(), 24)],
            )
            .await
            .unwrap();
        service.apply_loaded_configs(None).await.unwrap();
        assert_eq!(dp.ip_marks.lock().unwrap()[&7].len(), 1);
        assert_eq!(dp.port_marks.lock().unwrap()[&7].len(), 1);

        pool.execute("ALTER TABLE geo_ip_cidrs RENAME TO unavailable").await.unwrap();
        let (tx, rx) = broadcast::channel(1);
        let (report, mut attempts) = mpsc::unbounded_channel();
        let observer = service.clone();
        service.publication.resync.notify_one();
        let task = tokio::spawn(async move {
            observe_geo_changes(rx, "test", &observer.publication.resync, |keys| async {
                let result = observer.apply_loaded_configs(keys).await;
                report.send(result.is_ok()).unwrap();
                result
            })
            .await;
        });
        let limit = Duration::from_secs(5);
        assert_eq!(timeout(limit, attempts.recv()).await.unwrap(), Some(false));
        // Only the default flow should resolve this key when the cache returns.
        db.dst_ip_rule_store().insert_unchecked(rule(0, true, vec![geo])).await.unwrap();
        controller.delete(flow.id).await.unwrap().unwrap();
        assert!(service.publication.published_flows.lock().await.is_empty());
        pool.execute("ALTER TABLE unavailable RENAME TO geo_ip_cidrs").await.unwrap();
        timeout(limit, async { while !attempts.recv().await.unwrap() {} }).await.unwrap();
        drop(tx);
        timeout(limit, task).await.unwrap().unwrap();
        assert_eq!(*service.publication.published_flows.lock().await, HashSet::from([0]));
        assert_eq!(dp.ip_marks.lock().unwrap()[&0].len(), 1);
        assert!(dp.ip_marks.lock().unwrap()[&7].is_empty());
        assert!(dp.port_marks.lock().unwrap()[&7].is_empty());
        assert_eq!(*dp.invalidations.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn cancelled_second_flow_invalidates_the_first_flows_writes() {
        let (_db, pool, service, dp) = test_service().await;
        // Exhaust the single-connection cache so the second read cannot complete.
        let _busy = pool.acquire().await.unwrap();
        let first = rule(
            1,
            true,
            vec![WanIPRuleSource::Config(IpConfig {
                ip: "192.0.2.1".parse().unwrap(),
                prefix: 32,
            })],
        );
        let second = rule(2, true, vec![WanIPRuleSource::GeoKey(geo_key("CN"))]);
        let mut published = HashSet::new();
        let mut refresh =
            Box::pin(service.publish_flows(&mut published, [(1, vec![first]), (2, vec![second])]));
        assert!(futures::poll!(&mut refresh).is_pending());
        assert_eq!(dp.ip_marks.lock().unwrap()[&1].len(), 1);
        drop(refresh);
        assert_eq!(published, HashSet::from([1]));
        assert_eq!(*dp.invalidations.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn dst_ip_observer_reloads_all_flows_after_lag() {
        use crate::config_service::observer_test_support::retry_lagged_read;

        struct Marks(mpsc::UnboundedSender<u32>);
        impl FlowRuleDataplane for Marks {
            fn sync_flow_matches(&self, _: &[RuntimeFlowConfig]) {}
            fn set_dst_ip_marks(&self, id: u32, _: Vec<IpMarkInfo>) {
                self.0.send(id).unwrap();
            }
            fn invalidate_lan_cache(&self) {}
        }
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        db.dst_ip_rule_store()
            .insert_unchecked(rule(0, true, vec![WanIPRuleSource::GeoKey(geo_key("CN"))]))
            .await
            .unwrap();
        let geo = GeoIpService::new_for_test(db.clone()).await;
        let (tx, rx) = broadcast::channel(64);
        for _ in 0..129 {
            tx.send(DstIpEvent::GeoIpUpdated { changed_keys: HashSet::new() }).unwrap();
        }
        let (calls, mut synced) = mpsc::unbounded_channel();
        let store = db.dst_ip_rule_store();
        let mut service = DstIpRuleService::new(
            db,
            geo,
            broadcast::channel(1).1,
            Arc::new(Marks(calls)),
            Arc::default(),
        )
        .await;
        assert_eq!(synced.try_recv().unwrap(), 0);
        let task = retry_lagged_read(&store, "dst_ip_rule_configs", |conn| async move {
            service.store = DstIpRuleRepository::new(conn);
            observe_geo_changes(rx, "dst ip", &service.publication.resync, |keys| {
                service.apply_loaded_configs(keys)
            })
            .await;
        })
        .await;
        assert_eq!(timeout(Duration::from_secs(5), synced.recv()).await.unwrap(), Some(0));
        tx.send(DstIpEvent::GeoIpUpdated {
            changed_keys: HashSet::from([GeoFileCacheKey {
                name: "geoip".into(),
                key: "CN".into(),
            }]),
        })
        .unwrap();
        assert_eq!(timeout(Duration::from_secs(5), synced.recv()).await.unwrap(), Some(0));
        drop(tx);
        timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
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

    #[tokio::test]
    async fn batch_upsert_cidr_preserves_existing_port_rules_on_same_flow() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let geo_ip = GeoIpService::new_for_test(db.clone()).await;
        let (_tx, rx) = broadcast::channel(8);
        let dp = Arc::new(RecordingDataplane::default());
        let svc = DstIpRuleService::new(db, geo_ip, rx, dp.clone(), Arc::default()).await;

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

        let inv_before = *dp.invalidations.lock().unwrap();
        svc.insert_many(vec![cidr_a, cidr_b]).await.unwrap();

        let ports = dp.port_marks.lock().unwrap().get(&0).cloned().unwrap_or_default();
        assert_eq!(ports.len(), 1, "batch CIDR upsert must not wipe existing L4 port rules");
        assert_eq!(
            (ports[0].protocol, ports[0].start_port, ports[0].end_port, ports[0].mark),
            (L4ProtoMatch::Udp, 443, 443, FlowMark::new(FlowMarkAction::Drop, 0, false))
        );
        let ips = dp.ip_marks.lock().unwrap().get(&0).cloned().unwrap_or_default();
        assert_eq!(ips.len(), 2, "both batch CIDR rules must be applied");
        assert_eq!(
            *dp.invalidations.lock().unwrap(),
            inv_before + 1,
            "batch notify_changed must invalidate LAN cache once"
        );
    }
}
