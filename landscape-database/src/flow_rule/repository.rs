use std::collections::{HashMap, HashSet};

use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::flow::config::FlowConfig;
use landscape_common::domain::flow::{
    FlowEntryMatchMode, FlowEntryRule, FlowRuleConfigError, FlowTarget, ResolvedFlowEntryMatchMode,
    ResolvedFlowEntryRule, RuntimeFlowConfig,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect,
};

use crate::DBId;
use crate::dns_rule::entity::{DNSRuleConfigColumn, DNSRuleConfigEntity};
use crate::dst_ip_rule::entity::{DstIpRuleConfigColumn, DstIpRuleConfigEntity};
use crate::enrolled_device::repository::find_devices_by_ids;
use crate::repository::TryFromModel;
use crate::validator::{RepoValidator, SnapshotOwners, reject};

use super::entity::{Column, FlowConfigActiveModel, FlowConfigEntity, FlowConfigModel};

#[derive(Clone)]
pub struct FlowConfigRepository {
    db: DatabaseConnection,
}

impl FlowConfigRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn list_runtime_configs(&self) -> Result<Vec<RuntimeFlowConfig>, DbError> {
        let configs = self.list().await?;
        let devices = load_devices_for_configs(&self.db, &configs).await?;
        let mut result = Vec::new();

        for config in configs.into_iter().filter(|config| config.enable) {
            let flow_match_rules = config
                .flow_match_rules
                .into_iter()
                .filter_map(|rule| resolve_flow_entry_rule(rule, &devices))
                .collect();

            result.push(RuntimeFlowConfig { flow_id: config.flow_id, flow_match_rules });
        }

        Ok(result)
    }
}

// Disabled flows own their numeric ID too. The writer retries the entire check
// and mutation on a stale SQLite WAL snapshot, including across separate pools.
async fn has_other_flow_id_owner(
    txn: &DatabaseTransaction,
    config: &FlowConfig,
) -> Result<bool, DbError> {
    Ok(FlowConfigEntity::find()
        .select_only()
        .column(Column::Id)
        .filter(Column::FlowId.eq(config.flow_id))
        .filter(Column::Id.ne(config.id))
        .into_tuple::<DBId>()
        .one(txn)
        .await
        .map_err(DbError::database)?
        .is_some())
}

async fn load_devices_for_configs<C: ConnectionTrait>(
    db: &C,
    configs: &[FlowConfig],
) -> Result<DevicesById, DbError> {
    let mut device_ids = HashSet::new();
    for config in configs {
        for rule in &config.flow_match_rules {
            if let FlowEntryMatchMode::Device { device_id } = rule.mode {
                device_ids.insert(device_id);
            }
        }
    }
    find_devices_by_ids(db, device_ids).await
}

/// Index all resolvable peer rules, including disabled flows, in input order.
/// Missing references are reported when visiting their own row, so they cannot
/// mask an earlier conflict in the snapshot.
struct FlowRuleIndex<'a> {
    configs: &'a [FlowConfig],
    devices: DevicesById,
    owners: SnapshotOwners<ResolvedFlowEntryMatchMode>,
}

impl<'a> FlowRuleIndex<'a> {
    async fn new(txn: &DatabaseTransaction, configs: &'a [FlowConfig]) -> Result<Self, DbError> {
        let devices = load_devices_for_configs(txn, configs).await?;
        let mut owners = SnapshotOwners::new();
        for (i, config) in configs.iter().enumerate() {
            for rule in &config.flow_match_rules {
                if let Some(mode) = resolve_flow_entry_mode(&rule.mode, &devices) {
                    // An overlapping rule on a duplicate ID must not turn the
                    // first owner into the failing row. Keep looking for a
                    // peer with a different ID.
                    if let Some(first) = owners.other(&mode, i)
                        && configs[first].flow_id == config.flow_id
                    {
                        continue;
                    }
                    owners.insert(mode, i);
                }
            }
        }
        Ok(Self { configs, devices, owners })
    }

    fn validate(&self, i: usize) -> Result<(), DbError> {
        let rules = &self.configs[i].flow_match_rules;
        if let Some(id) = find_missing_device_id(rules.iter().map(|r| &r.mode), &self.devices) {
            return Err(reject(FlowRuleConfigError::DeviceNotFound(id)));
        }
        let resolved: Vec<_> = rules
            .iter()
            .filter_map(|rule| {
                resolve_flow_entry_mode(&rule.mode, &self.devices)
                    .map(|mode| (rule.mode.clone(), mode))
            })
            .collect();
        if let Some(duplicate) = find_duplicate_resolved_modes(&resolved) {
            return Err(reject(FlowRuleConfigError::DuplicateEntryRule(duplicate.to_string())));
        }
        for (mode, key) in resolved {
            if let Some(j) = self.owners.other(&key, i) {
                let other = &self.configs[j];
                return Err(reject(FlowRuleConfigError::ConflictEntryRule {
                    rule: mode.to_string(),
                    flow_remark: other.remark.clone(),
                    flow_id: other.flow_id,
                }));
            }
        }
        Ok(())
    }
}

type DevicesById = HashMap<DBId, landscape_common::domain::device::EnrolledDevice>;

fn find_missing_device_id<'a>(
    modes: impl IntoIterator<Item = &'a FlowEntryMatchMode>,
    devices: &DevicesById,
) -> Option<DBId> {
    for mode in modes {
        if let FlowEntryMatchMode::Device { device_id } = mode
            && !devices.contains_key(device_id)
        {
            return Some(*device_id);
        }
    }

    None
}

fn resolve_flow_entry_rule(
    rule: FlowEntryRule,
    devices: &DevicesById,
) -> Option<ResolvedFlowEntryRule> {
    match rule.mode {
        FlowEntryMatchMode::Device { device_id } => {
            let device = devices.get(&device_id)?;
            device.lan_network_id?;
            Some(ResolvedFlowEntryRule {
                qos: rule.qos,
                mode: ResolvedFlowEntryMatchMode::Mac { mac_addr: device.mac },
            })
        }
        FlowEntryMatchMode::Mac { mac_addr } => Some(ResolvedFlowEntryRule {
            qos: rule.qos,
            mode: ResolvedFlowEntryMatchMode::Mac { mac_addr },
        }),
        FlowEntryMatchMode::Ip { ip, prefix_len } => Some(ResolvedFlowEntryRule {
            qos: rule.qos,
            mode: ResolvedFlowEntryMatchMode::Ip { ip, prefix_len },
        }),
    }
}

fn resolve_flow_entry_mode(
    mode: &FlowEntryMatchMode,
    devices: &DevicesById,
) -> Option<ResolvedFlowEntryMatchMode> {
    match *mode {
        FlowEntryMatchMode::Device { device_id } => {
            let device = devices.get(&device_id)?;
            Some(ResolvedFlowEntryMatchMode::Mac { mac_addr: device.mac })
        }
        FlowEntryMatchMode::Mac { mac_addr } => Some(ResolvedFlowEntryMatchMode::Mac { mac_addr }),
        FlowEntryMatchMode::Ip { ip, prefix_len } => {
            Some(ResolvedFlowEntryMatchMode::Ip { ip, prefix_len })
        }
    }
}

fn find_duplicate_resolved_modes(
    resolved_modes: &[(FlowEntryMatchMode, ResolvedFlowEntryMatchMode)],
) -> Option<FlowEntryMatchMode> {
    let mut seen = HashSet::new();
    for (original_mode, resolved_mode) in resolved_modes {
        if !seen.insert(resolved_mode) {
            return Some(original_mode.clone());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::{DevicesById, find_duplicate_resolved_modes, find_missing_device_id};
    use landscape_common::domain::device::EnrolledDevice;
    use landscape_common::domain::flow::{FlowEntryMatchMode, ResolvedFlowEntryMatchMode};
    use landscape_common::net::MacAddr;
    use sea_orm::prelude::Uuid;
    use std::collections::HashMap;

    #[test]
    fn detects_duplicate_resolved_modes() {
        let mac_addr = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let resolved = vec![
            (
                FlowEntryMatchMode::Device { device_id: Uuid::new_v4() },
                ResolvedFlowEntryMatchMode::Mac { mac_addr },
            ),
            (FlowEntryMatchMode::Mac { mac_addr }, ResolvedFlowEntryMatchMode::Mac { mac_addr }),
        ];

        let duplicate = find_duplicate_resolved_modes(&resolved);

        assert!(matches!(duplicate, Some(FlowEntryMatchMode::Mac { .. })));
    }

    #[test]
    fn reports_missing_device_targets() {
        let device_id = Uuid::new_v4();
        let modes = [FlowEntryMatchMode::Device { device_id }];

        assert_eq!(find_missing_device_id(modes.iter(), &HashMap::new()), Some(device_id));
    }

    #[test]
    fn accepts_known_device_targets() {
        let device_id = Uuid::new_v4();
        let modes = [FlowEntryMatchMode::Device { device_id }];
        let devices: DevicesById = HashMap::from([(
            device_id,
            EnrolledDevice {
                id: device_id,
                update_at: 0.0,
                lan_network_id: None,
                name: "device".to_string(),
                fake_name: None,
                show_in_topology: false,
                icon: Default::default(),
                remark: None,
                hostname: None,
                mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
                ipv4: None,
                ipv6: None,
                tag_ids: vec![],
                legacy_tags: vec![],
                dhcp_custom_options: vec![],
                dhcp_filter_options: vec![],
            },
        )]);

        assert_eq!(find_missing_device_id(modes.iter(), &devices), None);
        // It is still a valid stored reference, but not a runtime MAC rule.
        let rule = super::FlowEntryRule { mode: modes[0].clone(), qos: None };
        assert!(super::resolve_flow_entry_rule(rule.clone(), &devices).is_none());
        let mut bound = devices;
        bound.get_mut(&device_id).unwrap().lan_network_id = Some(Uuid::new_v4());
        assert!(super::resolve_flow_entry_rule(rule, &bound).is_some());
    }
}

crate::impl_repository!(
    FlowConfigRepository,
    FlowConfigModel,
    FlowConfigEntity,
    FlowConfigActiveModel,
    FlowConfig,
    DBId
);

crate::impl_flow_store!(FlowConfigRepository, FlowConfigModel, FlowConfigEntity);

#[async_trait::async_trait]
impl RepoValidator<FlowConfig> for FlowConfigRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &FlowConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn normalize(
        &self,
        links: &crate::wan_link::repository::WanLinkNames<'_>,
        config: &mut FlowConfig,
    ) -> Result<(), DbError> {
        // Interface targets reference wan links by uuid; resolve strictly
        // and refresh the net-iface name mirror.
        for target in &mut config.flow_targets {
            if let FlowTarget::Interface { link_id, name } = &mut target.target {
                let iface = links.resolve(*link_id).await?;
                if name != iface {
                    *name = iface.to_string();
                }
            }
        }
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &FlowConfig,
    ) -> Result<(), DbError> {
        if has_other_flow_id_owner(txn, config).await? {
            return Err(reject(FlowRuleConfigError::DuplicateFlowId(config.flow_id)));
        }
        if config.flow_match_rules.is_empty() {
            return Ok(());
        }
        let mut configs = FlowConfigEntity::find()
            .filter(Column::Id.ne(config.id))
            .all(txn)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(FlowConfig::try_from_model)
            .collect::<Result<Vec<_>, _>>()?;
        let candidate = configs.len();
        configs.push(config.clone());
        FlowRuleIndex::new(txn, &configs).await?.validate(candidate)
    }

    async fn validate_snapshot_batch(
        &self,
        txn: &DatabaseTransaction,
        configs: &[FlowConfig],
    ) -> Result<(), (usize, DbError)> {
        let rules = FlowRuleIndex::new(txn, configs).await.map_err(|e| (0, e))?;
        // Check each row in full before reporting a later duplicate ID.
        let mut ids = HashSet::new();
        for (i, config) in configs.iter().enumerate() {
            if !ids.insert(config.flow_id) {
                return Err((i, reject(FlowRuleConfigError::DuplicateFlowId(config.flow_id))));
            }
            rules.validate(i).map_err(|e| (i, e))?;
        }
        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &FlowConfig,
    ) -> Result<(), DbError> {
        // Legacy databases can have several UUIDs sharing the same child rules.
        // Only the last owner may remove them.
        if has_other_flow_id_owner(txn, old).await? {
            return Ok(());
        }
        DNSRuleConfigEntity::delete_many()
            .filter(DNSRuleConfigColumn::FlowId.eq(old.flow_id))
            .exec(txn)
            .await
            .map_err(DbError::database)?;
        DstIpRuleConfigEntity::delete_many()
            .filter(DstIpRuleConfigColumn::FlowId.eq(old.flow_id))
            .exec(txn)
            .await
            .map_err(DbError::database)?;
        Ok(())
    }
}

#[cfg(test)]
mod wan_link_ref_tests {
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::flow::{FlowTarget, WeightedFlowTarget, config::FlowConfig};
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn pppd(ppp: &str) -> WanLinkKind {
        WanLinkKind::Pppd {
            ppp_iface_name: ppp.to_string(),
            peer_id: "peer".to_string(),
            password: "pass".to_string(),
            ac: None,
            plugin: Default::default(),
        }
    }

    fn link(id: Uuid, attach: &str, kind: WanLinkKind) -> WanLinkConfig {
        WanLinkConfig {
            id,
            name: String::new(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            session: landscape_common::domain::wan::link::WanSessionConfig {
                kind,
                v4: Default::default(),
                pd: Default::default(),
            },
            vlan: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
            portal: Default::default(),
            update_at: 0.0,
        }
    }

    fn flow_config(link_id: Uuid, name: &str) -> FlowConfig {
        FlowConfig {
            id: Uuid::new_v4(),
            enable: true,
            flow_id: 1,
            flow_match_rules: vec![],
            flow_targets: vec![WeightedFlowTarget::new(
                FlowTarget::Interface { link_id, name: name.to_string() },
                1,
            )],
            balance_mode: Default::default(),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    async fn setup() -> (LandscapeDBServiceProvider, Uuid) {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let id = Uuid::new_v4();
        provider.wan_link_store().upsert_unchecked(link(id, "eth1", pppd("ppp0"))).await.unwrap();
        (provider, id)
    }

    #[tokio::test]
    async fn referenced_link_blocks_direct_and_zone_deletion() {
        use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};
        let (provider, id) = setup().await;
        let mut iface = provider
            .iface_store()
            .upsert_unchecked(NetworkIfaceConfig::crate_bridge(
                "eth1".into(),
                Some(IfaceZoneType::Wan),
            ))
            .await
            .unwrap()
            .new;
        let flows = provider.flow_rule_store();
        let mut rule = flow_config(id, "ppp0");
        rule.enable = false;
        let rule = flows.insert(rule).await.unwrap().new;
        let links = provider.wan_link_store();
        assert!(links.ensure_iface_links_deletable("eth1").await.is_err());
        assert!(links.delete_and_get(id).await.is_err());
        iface.zone_type = IfaceZoneType::Lan;
        assert!(provider.iface_ops().change_zone_cascade(iface.clone()).await.is_err());
        assert_eq!(
            provider.iface_store().find_by_id("eth1".into()).await.unwrap().unwrap().zone_type,
            IfaceZoneType::Wan
        );
        assert!(links.find_by_id(id).await.unwrap().is_some());
        flows.delete_and_get(rule.id).await.unwrap();
        provider.iface_ops().change_zone_cascade(iface).await.unwrap();
        assert!(links.find_by_id(id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn interface_target_mirror_is_rewritten_from_the_link() {
        let (provider, link_id) = setup().await;

        let saved =
            provider.flow_rule_store().insert(flow_config(link_id, "stale")).await.unwrap().new;
        match &saved.flow_targets[0].target {
            FlowTarget::Interface { name, .. } => assert_eq!(name, "ppp0"),
            other => panic!("expected interface target, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn interface_target_with_unknown_link_id_is_rejected() {
        let (provider, _) = setup().await;

        let result = provider.flow_rule_store().insert(flow_config(Uuid::new_v4(), "ppp0")).await;
        assert!(result.is_err(), "an unknown link_id must be rejected");
    }
}

#[cfg(test)]
mod integrity_tests {
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::database::store::{ConfigFlowStore, ConfigStore};
    use landscape_common::database::{FlowId, ServiceConfigError};
    use landscape_common::domain::dns::rule::{DNSRuleConfig, FilterResult};
    use landscape_common::domain::flow::FlowRuleConfigError;
    use landscape_common::domain::flow::config::FlowConfig;
    use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
    use landscape_common::domain::init::InitConfig;
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn flow(id: Uuid, flow_id: FlowId) -> FlowConfig {
        FlowConfig {
            id,
            enable: true,
            flow_id,
            flow_match_rules: vec![],
            flow_targets: vec![],
            balance_mode: Default::default(),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    fn dns_rule(id: Uuid, flow_id: FlowId) -> DNSRuleConfig {
        DNSRuleConfig {
            id,
            name: format!("dns-{flow_id}"),
            index: 0,
            enable: true,
            filter: FilterResult::default(),
            upstream_id: Uuid::new_v4(),
            mark: Default::default(),
            qos: None,
            source: vec![],
            flow_id,
            update_at: 0.0,
        }
    }

    fn ip_rule(id: Uuid, flow_id: FlowId) -> WanIpRuleConfig {
        WanIpRuleConfig {
            id,
            name: None,
            index: 0,
            enable: true,
            mark: Default::default(),
            qos: None,
            source: vec![],
            remark: String::new(),
            flow_id,
            override_dns: false,
            update_at: 0.0,
        }
    }

    async fn seed_rules(
        provider: &LandscapeDBServiceProvider,
        victim_flow_id: FlowId,
        other_flow_id: FlowId,
    ) -> Uuid {
        let victim_flow_uuid = Uuid::new_v4();

        provider
            .flow_rule_store()
            .upsert_unchecked(flow(victim_flow_uuid, victim_flow_id))
            .await
            .unwrap();
        provider
            .flow_rule_store()
            .upsert_unchecked(flow(Uuid::new_v4(), other_flow_id))
            .await
            .unwrap();

        provider
            .dns_rule_store()
            .upsert_unchecked(dns_rule(Uuid::new_v4(), victim_flow_id))
            .await
            .unwrap();
        provider
            .dns_rule_store()
            .upsert_unchecked(dns_rule(Uuid::new_v4(), other_flow_id))
            .await
            .unwrap();

        provider
            .dst_ip_rule_store()
            .upsert_unchecked(ip_rule(Uuid::new_v4(), victim_flow_id))
            .await
            .unwrap();
        provider
            .dst_ip_rule_store()
            .upsert_unchecked(ip_rule(Uuid::new_v4(), other_flow_id))
            .await
            .unwrap();

        victim_flow_uuid
    }

    fn assert_duplicate(error: DbError, expected: FlowId) {
        assert!(
            matches!(
                error,
                DbError::Validation(ServiceConfigError::Flow(FlowRuleConfigError::DuplicateFlowId(id)))
                    if id == expected
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn numeric_id_belongs_to_one_uuid_even_when_disabled() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let flows = db.flow_rule_store();
        let mut original = flows.insert(flow(Uuid::new_v4(), 7)).await.unwrap().new;
        original.enable = false;
        let saved = flows.update(original).await.unwrap().new;
        assert!(!saved.enable);
        assert_duplicate(flows.insert(flow(Uuid::new_v4(), 7)).await.unwrap_err(), 7);

        let mut other = flows.insert(flow(Uuid::new_v4(), 8)).await.unwrap().new;
        let id = other.id;
        other.flow_id = 7;
        assert_duplicate(flows.update(other).await.unwrap_err(), 7);
        assert_eq!(flows.find_by_id(id).await.unwrap().unwrap().flow_id, 8);
    }

    #[tokio::test]
    async fn duplicate_numeric_id_rolls_back_batch_and_snapshot() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let flows = db.flow_rule_store();
        let original = flows.insert(flow(Uuid::new_v4(), 8)).await.unwrap().new;
        let duplicates = vec![flow(Uuid::new_v4(), 7), flow(Uuid::new_v4(), 7)];
        assert_duplicate(flows.insert_many(duplicates.clone()).await.unwrap_err(), 7);
        assert_eq!(flows.list().await.unwrap().len(), 1);

        let cfg = InitConfig { flow_rules: duplicates, ..Default::default() };
        let diagnostic =
            LandscapeDBServiceProvider::prepare_init_config(cfg.clone()).await.unwrap_err();
        assert!(diagnostic.to_string().contains("flow_rules[1]:"), "{diagnostic}");
        assert_duplicate(
            LandscapeDBServiceProvider::validate_init_config_can_import(cfg.clone())
                .await
                .unwrap_err(),
            7,
        );
        assert_duplicate(db.truncate_and_fit_from(Some(cfg)).await.unwrap_err(), 7);
        assert_eq!(flows.list().await.unwrap().len(), 1);
        assert!(flows.find_by_id(original.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn snapshot_reports_the_first_invalid_row_before_a_later_duplicate_flow_id() {
        use crate::validator::RepoValidator;
        use landscape_common::domain::flow::{FlowEntryMatchMode, FlowEntryRule};
        use sea_orm::TransactionTrait;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = db.flow_rule_store();
        let txn = db.database().begin().await.unwrap();
        let mut configs =
            [flow(Uuid::new_v4(), 1), flow(Uuid::new_v4(), 7), flow(Uuid::new_v4(), 7)];
        let device_id = Uuid::new_v4();
        configs[0].flow_match_rules.push(FlowEntryRule {
            mode: FlowEntryMatchMode::Device { device_id },
            qos: None,
        });
        let (index, error) = repo.validate_snapshot_batch(&txn, &configs).await.unwrap_err();
        assert_eq!(index, 0);
        assert!(matches!(
            error,
            DbError::Validation(ServiceConfigError::Flow(FlowRuleConfigError::DeviceNotFound(id)))
                if id == device_id
        ));

        configs[0].flow_match_rules.clear();
        let rule = FlowEntryRule {
            mode: FlowEntryMatchMode::Ip { ip: "192.0.2.1".parse().unwrap(), prefix_len: 32 },
            qos: None,
        };
        configs[1].flow_match_rules.push(rule.clone());
        configs[2].flow_match_rules.push(rule);
        let (index, error) = repo.validate_snapshot_batch(&txn, &configs).await.unwrap_err();
        assert_eq!(index, 2);
        assert_duplicate(error, 7);
        txn.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn snapshot_checks_missing_devices_then_local_duplicates_then_peer_rules() {
        use landscape_common::domain::flow::{FlowEntryMatchMode, FlowEntryRule};
        use landscape_common::net::MacAddr;

        let device_id = Uuid::new_v4();
        let missing = Uuid::new_v4();
        let device = serde_json::from_value(serde_json::json!({
            "id":device_id, "name":"nas", "mac":"02:00:00:00:00:01"
        }))
        .unwrap();
        let rule = |mode| FlowEntryRule { mode, qos: None };
        let mac = rule(FlowEntryMatchMode::Mac { mac_addr: MacAddr::new(2, 0, 0, 0, 0, 1) });
        let ip = rule(FlowEntryMatchMode::Ip { ip: "192.0.2.1".parse().unwrap(), prefix_len: 32 });
        let mut candidate = flow(Uuid::new_v4(), 1);
        candidate.flow_match_rules = vec![
            rule(FlowEntryMatchMode::Device { device_id }),
            ip.clone(),
            mac.clone(),
            rule(FlowEntryMatchMode::Device { device_id: missing }),
        ];
        let mut earlier = flow(Uuid::new_v4(), 2);
        earlier.flow_match_rules.push(ip);
        let mut later = flow(Uuid::new_v4(), 3);
        later.enable = false;
        later.remark = "MAC owner".into();
        later.flow_match_rules.push(mac);
        let mut cfg = InitConfig {
            flow_rules: vec![candidate, earlier, later],
            enrolled_devices: vec![device],
            ..Default::default()
        };
        let check = LandscapeDBServiceProvider::validate_init_config_can_import;
        assert!(matches!(
            check(cfg.clone()).await,
            Err(DbError::Validation(ServiceConfigError::Flow(FlowRuleConfigError::DeviceNotFound(id)))) if id == missing
        ));
        cfg.flow_rules[0].flow_match_rules.pop();
        assert!(matches!(
            check(cfg.clone()).await,
            Err(DbError::Validation(ServiceConfigError::Flow(FlowRuleConfigError::DuplicateEntryRule(rule)))) if rule.starts_with("MAC ")
        ));
        cfg.flow_rules[0].flow_match_rules.pop();
        // The first mode wins over the first peer, even for a disabled peer.
        assert!(matches!(
            check(cfg).await,
            Err(DbError::Validation(ServiceConfigError::Flow(FlowRuleConfigError::ConflictEntryRule {
                rule, flow_id: 3, flow_remark
            }))) if rule == format!("Device {device_id}") && flow_remark == "MAC owner"
        ));
    }

    #[tokio::test]
    async fn concurrent_inserts_of_same_numeric_id_have_one_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flow.db");
        let mut a = LandscapeDBServiceProvider::file_test_db(&path).await;
        let b = LandscapeDBServiceProvider::file_test_db(&path).await.flow_rule_store();

        // Pause the first real insert after its initial read establishes a WAL
        // snapshot. The competing pool commits before the stale writer resumes.
        let (read_tx, read_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let gate = std::sync::Mutex::new(Some((read_tx, resume_rx)));
        a.database.set_metric_callback(move |info| {
            if info.statement.sql.starts_with("SELECT ")
                && let Some((read, resume)) = gate.lock().unwrap().take()
            {
                read.send(()).unwrap();
                resume.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            }
        });
        let stale = tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current()
                .block_on(a.flow_rule_store().insert(flow(Uuid::new_v4(), 7)))
        });
        read_rx.await.unwrap();
        let winner = b.insert(flow(Uuid::new_v4(), 7)).await.unwrap().new;
        resume_tx.send(()).unwrap();
        assert_duplicate(stale.await.unwrap().unwrap_err(), 7);
        let rows = b.list().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, winner.id);
    }

    #[tokio::test]
    async fn only_the_last_legacy_owner_deletes_shared_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        let db = LandscapeDBServiceProvider::file_test_db(&path).await;
        let victim = seed_rules(&db, 7, 7).await;
        db.database.close().await.unwrap();

        // Startup (including the migrator) must tolerate pre-existing duplicates.
        let db = LandscapeDBServiceProvider::file_test_db(&path).await;
        let flows = db.flow_rule_store();
        flows.delete_and_get(victim).await.unwrap().unwrap();
        let remaining = flows.find_by_flow_id(7).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_ne!(remaining[0].id, victim);
        assert_eq!(db.dns_rule_store().find_by_flow_id(7).await.unwrap().len(), 2);
        assert_eq!(db.dst_ip_rule_store().find_by_flow_id(7).await.unwrap().len(), 2);

        flows.delete_and_get(remaining[0].id).await.unwrap().unwrap();
        assert!(db.dns_rule_store().find_by_flow_id(7).await.unwrap().is_empty());
        assert!(db.dst_ip_rule_store().find_by_flow_id(7).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_a_flow_removes_its_dns_and_dst_ip_rules() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let victim_flow_uuid = seed_rules(&provider, 7, 8).await;

        let deleted = provider.flow_rule_store().delete_and_get(victim_flow_uuid).await.unwrap();

        assert_eq!(deleted.map(|config| config.flow_id), Some(7));
        assert!(provider.flow_rule_store().find_by_id(victim_flow_uuid).await.unwrap().is_none());
        assert!(provider.dns_rule_store().find_by_flow_id(7).await.unwrap().is_empty());
        assert!(provider.dst_ip_rule_store().find_by_flow_id(7).await.unwrap().is_empty());
        assert_eq!(provider.dns_rule_store().find_by_flow_id(8).await.unwrap().len(), 1);
        assert_eq!(provider.dst_ip_rule_store().find_by_flow_id(8).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn insert_rejects_reserved_default_flow_id() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let result = provider.flow_rule_store().insert(flow(Uuid::new_v4(), 0)).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.flow_rule_store().list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_a_missing_flow_deletes_nothing() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        seed_rules(&provider, 7, 8).await;

        let deleted = provider.flow_rule_store().delete_and_get(Uuid::new_v4()).await.unwrap();

        assert!(deleted.is_none());
        assert_eq!(provider.dns_rule_store().find_by_flow_id(7).await.unwrap().len(), 1);
        assert_eq!(provider.dst_ip_rule_store().find_by_flow_id(7).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn balance_mode_json_persists_and_tolerates_future_schema_downgrade() {
        use crate::flow_rule::entity::FlowConfigModel;
        use landscape_common::domain::flow::config::FlowBalanceMode;

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let id = Uuid::new_v4();
        let mut cfg = flow(id, 5);
        cfg.balance_mode = FlowBalanceMode::FiveTuple;

        provider.flow_rule_store().upsert_unchecked(cfg).await.unwrap();
        let loaded = provider.flow_rule_store().find_by_id(id).await.unwrap().unwrap();
        assert_eq!(loaded.balance_mode, FlowBalanceMode::FiveTuple);

        let model_with_extra = FlowConfigModel {
            id,
            enable: true,
            flow_id: 5,
            flow_match_rules: serde_json::json!([]),
            packet_handle_iface_name: serde_json::json!([]),
            balance_mode: serde_json::json!({ "t": "five_tuple", "sticky_timeout_secs": 120 }),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        };
        use crate::repository::TryFromModel;
        assert_eq!(
            FlowConfig::try_from_model(model_with_extra).unwrap().balance_mode,
            FlowBalanceMode::FiveTuple
        );

        let model_with_unknown = FlowConfigModel {
            balance_mode: serde_json::json!({ "t": "future_mode", "seed": 7 }),
            ..FlowConfigModel {
                id,
                enable: true,
                flow_id: 5,
                flow_match_rules: serde_json::json!([]),
                packet_handle_iface_name: serde_json::json!([]),
                balance_mode: serde_json::json!({}),
                name: String::new(),
                remark: String::new(),
                update_at: 0.0,
            }
        };
        assert_eq!(
            FlowConfig::try_from_model(model_with_unknown).unwrap().balance_mode,
            FlowBalanceMode::DstIp
        );
    }
}
