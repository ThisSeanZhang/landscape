use std::collections::{HashMap, HashSet};

use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::flow::config::FlowConfig;
use landscape_common::domain::flow::{
    FlowEntryMatchMode, FlowEntryRule, FlowRuleConfigError, FlowRuntimeConfig, FlowTarget,
    ResolvedFlowEntryMatchMode, ResolvedFlowEntryRule,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
};

use crate::DBId;
use crate::dns_rule::entity::{DNSRuleConfigColumn, DNSRuleConfigEntity};
use crate::dst_ip_rule::entity::{DstIpRuleConfigColumn, DstIpRuleConfigEntity};
use crate::enrolled_device::repository::find_devices_by_ids;
use crate::repository::TryFromModel;
use crate::validator::{RepoValidator, reject};

use super::entity::{FlowConfigActiveModel, FlowConfigEntity, FlowConfigModel};

#[derive(Clone)]
pub struct FlowConfigRepository {
    db: DatabaseConnection,
}

impl FlowConfigRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn list_runtime_configs(&self) -> Result<Vec<FlowRuntimeConfig>, DbError> {
        let configs = self.list().await?;
        let devices = load_devices_for_configs(&self.db, &configs).await?;
        let mut result = Vec::new();

        for config in configs.into_iter().filter(|config| config.enable) {
            let flow_match_rules = config
                .flow_match_rules
                .into_iter()
                .filter_map(|rule| resolve_flow_entry_rule(rule, &devices))
                .collect();

            result.push(FlowRuntimeConfig { flow_id: config.flow_id, flow_match_rules });
        }

        Ok(result)
    }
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

async fn load_devices_for_modes<C: ConnectionTrait>(
    db: &C,
    modes: &[FlowEntryMatchMode],
) -> Result<DevicesById, DbError> {
    find_devices_by_ids(db, collect_device_ids(modes.iter())).await
}

async fn find_resolved_conflict_for_modes<C: ConnectionTrait>(
    db: &C,
    exclude_id: DBId,
    modes: &[FlowEntryMatchMode],
) -> Result<Option<(FlowEntryMatchMode, FlowConfig)>, DbError> {
    let configs: Vec<FlowConfig> = FlowConfigEntity::find()
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(FlowConfig::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
    let mut devices = load_devices_for_configs(db, &configs).await?;
    devices.extend(load_devices_for_modes(db, modes).await?);

    if let Some(device_id) = find_missing_device_id(modes.iter(), &devices) {
        return Err(reject(FlowRuleConfigError::DeviceNotFound(device_id)));
    }

    for mode in modes {
        let Some(resolved) = resolve_flow_entry_mode(mode.clone(), &devices) else {
            continue;
        };
        for config in &configs {
            if config.id == exclude_id {
                continue;
            }
            for rule in &config.flow_match_rules {
                if let Some(rule_mode) = resolve_flow_entry_mode(rule.mode.clone(), &devices)
                    && rule_mode == resolved
                {
                    return Ok(Some((mode.clone(), config.clone())));
                }
            }
        }
    }

    Ok(None)
}

async fn resolve_modes<C: ConnectionTrait>(
    db: &C,
    modes: &[FlowEntryMatchMode],
) -> Result<Vec<(FlowEntryMatchMode, ResolvedFlowEntryMatchMode)>, DbError> {
    let devices = load_devices_for_modes(db, modes).await?;

    if let Some(device_id) = find_missing_device_id(modes.iter(), &devices) {
        return Err(reject(FlowRuleConfigError::DeviceNotFound(device_id)));
    }

    Ok(modes
        .iter()
        .filter_map(|mode| {
            resolve_flow_entry_mode(mode.clone(), &devices).and_then(|resolved| {
                into_resolved_match_mode(resolved).map(|resolved| (mode.clone(), resolved))
            })
        })
        .collect())
}

async fn validate_modes_resolvable<C: ConnectionTrait>(
    db: &C,
    modes: &[FlowEntryMatchMode],
) -> Result<(), DbError> {
    let devices = load_devices_for_modes(db, modes).await?;

    if let Some(device_id) = find_missing_device_id(modes.iter(), &devices) {
        return Err(reject(FlowRuleConfigError::DeviceNotFound(device_id)));
    }

    Ok(())
}

type DevicesById =
    std::collections::HashMap<DBId, landscape_common::domain::device::EnrolledDevice>;

fn collect_device_ids<'a>(
    modes: impl IntoIterator<Item = &'a FlowEntryMatchMode>,
) -> HashSet<DBId> {
    let mut device_ids = HashSet::new();
    for mode in modes {
        if let FlowEntryMatchMode::Device { device_id } = mode {
            device_ids.insert(*device_id);
        }
    }
    device_ids
}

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
    mode: FlowEntryMatchMode,
    devices: &DevicesById,
) -> Option<FlowEntryMatchMode> {
    match mode {
        FlowEntryMatchMode::Device { device_id } => {
            let device = devices.get(&device_id)?;
            Some(FlowEntryMatchMode::Mac { mac_addr: device.mac })
        }
        mode => Some(mode),
    }
}

fn into_resolved_match_mode(mode: FlowEntryMatchMode) -> Option<ResolvedFlowEntryMatchMode> {
    match mode {
        FlowEntryMatchMode::Mac { mac_addr } => Some(ResolvedFlowEntryMatchMode::Mac { mac_addr }),
        FlowEntryMatchMode::Ip { ip, prefix_len } => {
            Some(ResolvedFlowEntryMatchMode::Ip { ip, prefix_len })
        }
        FlowEntryMatchMode::Device { .. } => None,
    }
}

fn find_duplicate_resolved_modes(
    resolved_modes: &[(FlowEntryMatchMode, ResolvedFlowEntryMatchMode)],
) -> Option<FlowEntryMatchMode> {
    let mut seen = HashMap::new();
    for (original_mode, resolved_mode) in resolved_modes {
        if seen.insert(resolved_mode.clone(), original_mode.clone()).is_some() {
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
        txn: &DatabaseTransaction,
        config: &mut FlowConfig,
    ) -> Result<(), DbError> {
        // Interface targets reference wan links by uuid; resolve strictly
        // and refresh the net-iface name mirror.
        if config.flow_targets.iter().any(|t| matches!(t.target, FlowTarget::Interface { .. })) {
            let links = crate::wan_link::repository::net_iface_map(txn).await?;
            for target in &mut config.flow_targets {
                if let FlowTarget::Interface { link_id, name } = &mut target.target {
                    let iface = crate::wan_link::repository::resolve_wan_link_name(
                        &links,
                        *link_id,
                        "flow target",
                    )?;
                    if name != iface {
                        *name = iface.to_string();
                    }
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
        let modes: Vec<_> = config.flow_match_rules.iter().map(|r| r.mode.clone()).collect();

        validate_modes_resolvable(txn, &modes).await?;

        let resolved_modes = resolve_modes(txn, &modes).await?;
        if let Some(duplicate) = find_duplicate_resolved_modes(&resolved_modes) {
            return Err(reject(FlowRuleConfigError::DuplicateEntryRule(duplicate.to_string())));
        }

        if let Some((conflict_mode, conflict_config)) =
            find_resolved_conflict_for_modes(txn, config.id, &modes).await?
        {
            return Err(reject(FlowRuleConfigError::ConflictEntryRule {
                rule: conflict_mode.to_string(),
                flow_remark: conflict_config.remark,
                flow_id: conflict_config.flow_id,
            }));
        }
        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &FlowConfig,
    ) -> Result<(), DbError> {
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
mod cascade_delete_tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::database::store::{ConfigFlowStore, ConfigStore};
    use landscape_common::domain::dns::rule::{DNSRuleConfig, FilterResult};
    use landscape_common::domain::flow::config::FlowConfig;
    use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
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

    async fn setup_rules(
        victim_flow_id: FlowId,
        other_flow_id: FlowId,
    ) -> (LandscapeDBServiceProvider, Uuid) {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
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

        (provider, victim_flow_uuid)
    }

    #[tokio::test]
    async fn deleting_a_flow_removes_its_dns_and_dst_ip_rules() {
        let (provider, victim_flow_uuid) = setup_rules(7, 8).await;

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
        let (provider, _) = setup_rules(7, 8).await;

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
