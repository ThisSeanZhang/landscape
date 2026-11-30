use std::collections::{HashMap, HashSet};

use landscape_common::database::FlowId;
use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::flow::config::FlowConfig;
use landscape_common::domain::flow::{
    FlowEntryMatchMode, FlowEntryRule, FlowRuleConfigError, FlowRuleError, FlowTarget,
    ResolvedFlowEntryMatchMode, ResolvedFlowEntryRule, RuntimeFlowConfig,
};
use migration::Expr;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, TransactionTrait};

use crate::DBId;
use crate::dns_rule::entity::{DNSRuleConfigColumn, DNSRuleConfigEntity};
use crate::dst_ip_rule::entity::{DstIpRuleConfigColumn, DstIpRuleConfigEntity};
use crate::enrolled_device::repository::EnrolledDeviceRepository;
use crate::flow_rule::entity::Column;

use super::entity::{FlowConfigActiveModel, FlowConfigEntity, FlowConfigModel};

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
        let devices = self.load_devices_for_configs(&configs).await?;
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

    async fn load_devices_for_configs(
        &self,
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

        let devices = EnrolledDeviceRepository::new(self.db.clone())
            .find_ids(device_ids.into_iter().collect())
            .await?;
        Ok(devices.into_iter().map(|device| (device.id, device)).collect())
    }

    pub async fn find_by_flow_id(&self, flow_id: FlowId) -> Result<Option<FlowConfig>, DbError> {
        let result =
            FlowConfigEntity::find().filter(Column::FlowId.eq(flow_id)).one(&self.db).await?;

        Ok(result.map(From::from))
    }

    pub async fn delete_flow_with_rules(&self, id: DBId) -> Result<Option<FlowConfig>, DbError> {
        crate::writer::txn_retry_loop!(self, |txn| async move {
            let model = FlowConfigEntity::find_by_id(id).one(txn).await?;
            let Some(model) = model else {
                return Ok::<_, crate::writer::UpsertErr>(None);
            };
            let flow_id = model.flow_id;
            DNSRuleConfigEntity::delete_many()
                .filter(DNSRuleConfigColumn::FlowId.eq(flow_id))
                .exec(txn)
                .await?;
            DstIpRuleConfigEntity::delete_many()
                .filter(DstIpRuleConfigColumn::FlowId.eq(flow_id))
                .exec(txn)
                .await?;
            FlowConfigEntity::delete_by_id(id).exec(txn).await?;
            Ok::<_, crate::writer::UpsertErr>(Some(model.into()))
        })
    }

    /// 查询是否有其他 flow config（排除 exclude_id）包含相同的入口匹配规则
    pub async fn find_conflict_by_entry_mode(
        &self,
        exclude_id: DBId,
        mode: &FlowEntryMatchMode,
    ) -> Result<Option<FlowConfig>, DbError> {
        let (condition_sql, params) = match mode {
            FlowEntryMatchMode::Mac { mac_addr } => (
                "json_extract(json_each.value, '$.mode.t') = 'mac' AND json_extract(json_each.value, '$.mode.mac_addr') = ?",
                vec![sea_orm::Value::String(Some(Box::new(mac_addr.to_string())))],
            ),
            FlowEntryMatchMode::Ip { ip, prefix_len } => (
                "json_extract(json_each.value, '$.mode.t') = 'ip' AND json_extract(json_each.value, '$.mode.ip') = ? AND json_extract(json_each.value, '$.mode.prefix_len') = ?",
                vec![
                    sea_orm::Value::String(Some(Box::new(ip.to_string()))),
                    sea_orm::Value::Int(Some(*prefix_len as i32)),
                ],
            ),
            FlowEntryMatchMode::Device { device_id } => (
                "json_extract(json_each.value, '$.mode.t') = 'device' AND json_extract(json_each.value, '$.mode.device_id') = ?",
                vec![sea_orm::Value::String(Some(Box::new(device_id.to_string())))],
            ),
        };

        let full_sql = format!(
            "EXISTS (
            SELECT 1 FROM json_each(flow_match_rules)
            WHERE {}
        )",
            condition_sql
        );

        let expr = Expr::cust_with_values(&full_sql, params);

        let result = FlowConfigEntity::find()
            .filter(Column::Id.ne(exclude_id))
            .filter(expr)
            .one(&self.db)
            .await?;

        Ok(result.map(From::from))
    }

    pub async fn find_resolved_conflict_by_entry_mode(
        &self,
        exclude_id: DBId,
        mode: &FlowEntryMatchMode,
    ) -> Result<Option<FlowConfig>, DbError> {
        let configs = self.list().await?;
        let mut devices = self.load_devices_for_configs(&configs).await?;
        if let FlowEntryMatchMode::Device { device_id } = mode
            && !devices.contains_key(device_id)
            && let Some(device) =
                ConfigStore::find_by_id(&EnrolledDeviceRepository::new(self.db.clone()), *device_id)
                    .await?
        {
            devices.insert(device.id, device);
        }
        let Some(target_mode) = resolve_flow_entry_mode(mode.clone(), &devices) else {
            return Ok(None);
        };

        for config in configs {
            if config.id == exclude_id {
                continue;
            }

            for rule in &config.flow_match_rules {
                if let Some(mode) = resolve_flow_entry_mode(rule.mode.clone(), &devices)
                    && mode == target_mode
                {
                    return Ok(Some(config));
                }
            }
        }

        Ok(None)
    }

    pub async fn find_resolved_conflict_for_modes(
        &self,
        exclude_id: DBId,
        modes: &[FlowEntryMatchMode],
    ) -> Result<Option<(FlowEntryMatchMode, FlowConfig)>, FlowRuleError> {
        let configs = self.list().await?;
        let mut devices = self.load_devices_for_configs(&configs).await?;
        devices.extend(self.load_devices_for_modes(modes).await?);

        if let Some(device_id) = find_missing_device_id(modes.iter(), &devices) {
            return Err(FlowRuleConfigError::DeviceNotFound(device_id).into());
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

    pub async fn resolve_modes(
        &self,
        modes: &[FlowEntryMatchMode],
    ) -> Result<Vec<(FlowEntryMatchMode, ResolvedFlowEntryMatchMode)>, FlowRuleError> {
        let devices = self.load_devices_for_modes(modes).await?;

        if let Some(device_id) = find_missing_device_id(modes.iter(), &devices) {
            return Err(FlowRuleConfigError::DeviceNotFound(device_id).into());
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

    async fn load_devices_for_modes(
        &self,
        modes: &[FlowEntryMatchMode],
    ) -> Result<DevicesById, DbError> {
        let device_ids = collect_device_ids(modes.iter());
        let devices = EnrolledDeviceRepository::new(self.db.clone())
            .find_ids(device_ids.into_iter().collect())
            .await?;
        Ok(devices.into_iter().map(|device| (device.id, device)).collect())
    }

    pub async fn validate_modes_resolvable(
        &self,
        modes: &[FlowEntryMatchMode],
    ) -> Result<(), FlowRuleError> {
        let devices = self.load_devices_for_modes(modes).await?;

        if let Some(device_id) = find_missing_device_id(modes.iter(), &devices) {
            return Err(FlowRuleConfigError::DeviceNotFound(device_id).into());
        }

        Ok(())
    }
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

pub fn find_duplicate_resolved_modes(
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
                iface_name: None,
                name: "device".to_string(),
                fake_name: None,
                remark: None,
                hostname: None,
                mac: MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
                ipv4: None,
                ipv6: None,
                tag: vec![],
                dhcp_custom_options: vec![],
                dhcp_filter_options: vec![],
            },
        )]);

        assert_eq!(find_missing_device_id(modes.iter(), &devices), None);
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
impl landscape_common::database::validator::StoreValidator<FlowConfig> for FlowConfigRepository {
    async fn check_zone(
        &self,
        _config: &FlowConfig,
    ) -> Result<(), landscape_common::service::ServiceConfigError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        config: &mut FlowConfig,
    ) -> Result<(), landscape_common::service::ServiceConfigError> {
        fn map_err(e: FlowRuleError) -> landscape_common::service::ServiceConfigError {
            match e {
                FlowRuleError::Config(e) => e.into(),
                FlowRuleError::Database(e) => {
                    landscape_common::service::ServiceConfigError::internal(e)
                }
            }
        }

        // Interface targets reference wan links by uuid; resolve strictly
        // and refresh the net-iface name mirror.
        if config.flow_targets.iter().any(|t| matches!(t.target, FlowTarget::Interface { .. })) {
            let links = crate::wan_link::repository::WanLinkRepository::new(self.db.clone())
                .net_iface_map()
                .await
                .map_err(landscape_common::service::ServiceConfigError::internal)?;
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

        let modes: Vec<_> = config.flow_match_rules.iter().map(|r| r.mode.clone()).collect();

        self.validate_modes_resolvable(&modes).await.map_err(map_err)?;

        let resolved_modes = self.resolve_modes(&modes).await.map_err(map_err)?;
        if let Some(duplicate) = find_duplicate_resolved_modes(&resolved_modes) {
            return Err(landscape_common::service::ServiceConfigError::Flow(
                FlowRuleConfigError::DuplicateEntryRule(duplicate.to_string()),
            ));
        }

        if let Some((conflict_mode, conflict_config)) =
            self.find_resolved_conflict_for_modes(config.id, &modes).await.map_err(map_err)?
        {
            return Err(landscape_common::service::ServiceConfigError::Flow(
                FlowRuleConfigError::ConflictEntryRule {
                    rule: conflict_mode.to_string(),
                    flow_remark: conflict_config.remark,
                    flow_id: conflict_config.flow_id,
                },
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod wan_link_ref_tests {
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::flow::{
        FlowEntryMatchMode, FlowEntryRule, FlowRuleConfigError, FlowTarget, WeightedFlowTarget,
        config::FlowConfig,
    };
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use landscape_common::service::ServiceConfigError;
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
            kind,
            v4: Default::default(),
            pd: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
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
        provider.wan_link_store().upsert(link(id, "eth1", pppd("ppp0"))).await.unwrap();
        (provider, id)
    }

    #[tokio::test]
    async fn interface_target_mirror_is_rewritten_from_the_link() {
        let (provider, link_id) = setup().await;

        let saved = provider
            .flow_rule_store()
            .checked_upsert(flow_config(link_id, "stale"))
            .await
            .unwrap()
            .new;
        match &saved.flow_targets[0].target {
            FlowTarget::Interface { name, .. } => assert_eq!(name, "ppp0"),
            other => panic!("expected interface target, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn interface_target_with_unknown_link_id_is_rejected() {
        let (provider, _) = setup().await;

        let result =
            provider.flow_rule_store().checked_upsert(flow_config(Uuid::new_v4(), "ppp0")).await;
        assert!(result.is_err(), "an unknown link_id must be rejected");
    }
}

#[cfg(test)]
mod cascade_delete_tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::error::DbError;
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

        provider.flow_rule_store().upsert(flow(victim_flow_uuid, victim_flow_id)).await.unwrap();
        provider.flow_rule_store().upsert(flow(Uuid::new_v4(), other_flow_id)).await.unwrap();

        provider.dns_rule_store().upsert(dns_rule(Uuid::new_v4(), victim_flow_id)).await.unwrap();
        provider.dns_rule_store().upsert(dns_rule(Uuid::new_v4(), other_flow_id)).await.unwrap();

        provider.dst_ip_rule_store().upsert(ip_rule(Uuid::new_v4(), victim_flow_id)).await.unwrap();
        provider.dst_ip_rule_store().upsert(ip_rule(Uuid::new_v4(), other_flow_id)).await.unwrap();

        (provider, victim_flow_uuid)
    }

    #[tokio::test]
    async fn deleting_a_flow_removes_its_dns_and_dst_ip_rules() {
        let (provider, victim_flow_uuid) = setup_rules(7, 8).await;

        let deleted =
            provider.flow_rule_store().delete_flow_with_rules(victim_flow_uuid).await.unwrap();

        assert_eq!(deleted.map(|config| config.flow_id), Some(7));
        assert!(provider.flow_rule_store().find_by_id(victim_flow_uuid).await.unwrap().is_none());
        assert!(provider.dns_rule_store().find_by_flow_id(7).await.unwrap().is_empty());
        assert!(provider.dst_ip_rule_store().find_by_flow_id(7).await.unwrap().is_empty());
        assert_eq!(provider.dns_rule_store().find_by_flow_id(8).await.unwrap().len(), 1);
        assert_eq!(provider.dst_ip_rule_store().find_by_flow_id(8).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn checked_upsert_rejects_reserved_default_flow_id() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let result = provider.flow_rule_store().checked_upsert(flow(Uuid::new_v4(), 0)).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.flow_rule_store().list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_a_missing_flow_deletes_nothing() {
        let (provider, _) = setup_rules(7, 8).await;

        let deleted =
            provider.flow_rule_store().delete_flow_with_rules(Uuid::new_v4()).await.unwrap();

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

        provider.flow_rule_store().upsert(cfg).await.unwrap();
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
        assert_eq!(FlowConfig::from(model_with_extra).balance_mode, FlowBalanceMode::FiveTuple);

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
        assert_eq!(FlowConfig::from(model_with_unknown).balance_mode, FlowBalanceMode::DstIp);
    }
}
