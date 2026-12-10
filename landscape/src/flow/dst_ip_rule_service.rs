use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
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
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::geo::ip_service::GeoIpService;

#[derive(Clone)]
pub struct DstIpRuleService {
    store: DstIpRuleRepository,
    geo_ip_service: GeoIpService,
    dataplane: Arc<dyn FlowRuleDataplane>,
}

impl DstIpRuleService {
    pub async fn new(
        store: LandscapeDBServiceProvider,
        geo_ip_service: GeoIpService,
        mut receiver: broadcast::Receiver<DstIpEvent>,
        dataplane: Arc<dyn FlowRuleDataplane>,
    ) -> Self {
        let store = store.dst_ip_rule_store();
        let dst_ip_rule_service = Self { store, geo_ip_service, dataplane };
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
                        if affected_flows.is_empty() {
                            continue;
                        }
                        let affected_configs = configs
                            .into_iter()
                            .filter(|rule| affected_flows.contains(&rule.flow_id))
                            .collect();
                        dst_ip_rule_service_clone.apply_configs(affected_configs).await;
                    }
                }
            }
        });

        dst_ip_rule_service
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

    async fn refresh_flow(&self, flow_id: u32) {
        let rules = match self.list_flow_configs(flow_id).await {
            Ok(rules) => rules,
            Err(error) => {
                tracing::error!("failed to load dst ip rules for flow {flow_id}: {error:?}");
                return;
            }
        };
        update_flow_dst_ip_map(self.geo_ip_service.clone(), self.dataplane.clone(), flow_id, rules)
            .await;
        self.dataplane.invalidate_lan_cache();
    }

    async fn apply_configs(&self, configs: Vec<WanIpRuleConfig>) {
        let mut flow_ids = HashSet::new();
        let mut rule_map: HashMap<u32, Vec<WanIpRuleConfig>> = HashMap::new();

        for r in configs.into_iter() {
            flow_ids.insert(r.flow_id);
            rule_map.entry(r.flow_id).or_default().push(r);
        }

        for flow_id in flow_ids {
            let rules = rule_map.remove(&flow_id).unwrap_or_default();
            let geo_ip_service = self.geo_ip_service.clone();
            update_flow_dst_ip_map(geo_ip_service, self.dataplane.clone(), flow_id, rules).await;
        }
        // TODO: 应当只清理当前 Flow 的缓存
        self.dataplane.invalidate_lan_cache();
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
        if affected_flows.is_empty() {
            return;
        }
        for flow_id in affected_flows {
            let rules = match self.list_flow_configs(flow_id).await {
                Ok(rules) => rules,
                Err(error) => {
                    tracing::error!("failed to load dst ip rules for flow {flow_id}: {error:?}");
                    continue;
                }
            };
            update_flow_dst_ip_map(
                self.geo_ip_service.clone(),
                self.dataplane.clone(),
                flow_id,
                rules,
            )
            .await;
        }
        self.dataplane.invalidate_lan_cache();
    }

    async fn notify_deleted(&self, old: Self::Config) {
        self.refresh_flow(old.flow_id).await;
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

async fn update_flow_dst_ip_map(
    geo_ip_service: GeoIpService,
    dataplane: Arc<dyn FlowRuleDataplane>,
    flow_id: u32,
    rules: Vec<WanIpRuleConfig>,
) {
    let mut rules: Vec<WanIpRuleConfig> = rules.into_iter().filter(|r| r.enable).collect();
    rules.sort_by_key(|a| a.index);
    tracing::info!("[flow_id: {flow_id}] update dst ip rules: {rules:?}");
    let port_marks = extract_port_marks(&rules);
    let result = geo_ip_service.convert_config_to_runtime_rule(rules).await;
    dataplane.set_dst_ip_marks(flow_id, result);
    dataplane.set_dst_port_marks(flow_id, port_marks);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use landscape_common::{
        domain::flow::{
            IpConfig, L4ProtoMatch, PortRuleConfig, WanIPRuleSource,
            mark::{FlowMark, FlowMarkAction},
        },
        domain::geo::{GeoConfigKey, GeoFileCacheKey},
    };
    use uuid::Uuid;

    use super::{WanIpRuleConfig, affected_flow_ids, extract_port_marks};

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

    #[tokio::test]
    async fn batch_upsert_cidr_preserves_existing_port_rules_on_same_flow() {
        use std::sync::{Arc, Mutex};

        use landscape_common::{
            database::controller::ConfigStoreController,
            domain::flow::{
                RuntimeFlowConfig,
                dataplane::FlowRuleDataplane,
                ip_mark::{IpMarkInfo, PortMarkInfo},
            },
        };
        use landscape_database::provider::LandscapeDBServiceProvider;
        use tokio::sync::broadcast;

        use super::DstIpRuleService;
        use crate::geo::ip_service::GeoIpService;

        #[derive(Default)]
        struct RecordingDataplane {
            ip_marks: Mutex<std::collections::HashMap<u32, Vec<IpMarkInfo>>>,
            port_marks: Mutex<std::collections::HashMap<u32, Vec<PortMarkInfo>>>,
            invalidations: Mutex<usize>,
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

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let geo_ip = GeoIpService::new_for_test(db.clone()).await;
        let (_tx, rx) = broadcast::channel(8);
        let dp = Arc::new(RecordingDataplane::default());
        let svc = DstIpRuleService::new(db, geo_ip, rx, dp.clone()).await;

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
        svc.checked_set(port_rule).await.unwrap();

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
        svc.checked_set_list(vec![cidr_a, cidr_b]).await.unwrap();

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
