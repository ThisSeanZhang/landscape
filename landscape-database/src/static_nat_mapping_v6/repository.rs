use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::Ipv6Addr,
};

use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::domain::static_nat::config6::{
    RuntimeStaticNatMappingV6Config, StaticNatMappingV6Config, StaticNatV6Target,
};
use landscape_common::domain::static_nat::error::StaticNatConfigError;
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction};

use super::entity::{
    StaticNatMappingV6ConfigActiveModel, StaticNatMappingV6ConfigEntity,
    StaticNatMappingV6ConfigModel,
};
use crate::DBId;
use crate::enrolled_device::repository::find_devices_by_ids;
use crate::validator::{RepoValidator, reject};

#[derive(Clone)]
pub struct StaticNatMappingV6Repository {
    db: DatabaseConnection,
}

impl StaticNatMappingV6Repository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn list_runtime_configs_v6(
        &self,
        wan_iid: u64,
        dynamic_device_ipv6s: &HashMap<DBId, HashSet<Ipv6Addr>>,
    ) -> Result<Vec<RuntimeStaticNatMappingV6Config>, DbError> {
        let configs: Vec<StaticNatMappingV6Config> = self.list().await?;

        Ok(configs
            .into_iter()
            .filter(|config| config.enable)
            .flat_map(|config| {
                resolve_static_nat_mapping_v6_configs(config, dynamic_device_ipv6s, wan_iid)
            })
            .collect())
    }
}

async fn load_devices_for_configs<C: ConnectionTrait>(
    db: &C,
    configs: &[StaticNatMappingV6Config],
) -> Result<HashMap<DBId, EnrolledDevice>, DbError> {
    let mut device_ids = HashSet::new();
    for config in configs {
        if config.enable
            && !config.l4_protocols.is_empty()
            && let Some(StaticNatV6Target::Device { device_ids: ids }) = config.lan_target.as_ref()
        {
            device_ids.extend(ids);
        }
    }
    find_devices_by_ids(db, device_ids).await
}

fn validate_runtime_target_v6(
    devices: &HashMap<DBId, EnrolledDevice>,
    config: &StaticNatMappingV6Config,
) -> Result<(), DbError> {
    if let Some(StaticNatV6Target::Device { device_ids }) = config.lan_target.as_ref()
        && config.enable
        && !config.l4_protocols.is_empty()
    {
        for device_id in device_ids {
            if !device_id.is_nil() && !devices.contains_key(device_id) {
                return Err(reject(StaticNatConfigError::DeviceNotFound(*device_id)));
            }
        }
    }

    Ok(())
}

fn resolve_static_nat_mapping_v6_configs(
    config: StaticNatMappingV6Config,
    dynamic_device_ipv6s: &HashMap<DBId, HashSet<Ipv6Addr>>,
    wan_iid: u64,
) -> Vec<RuntimeStaticNatMappingV6Config> {
    let lan_ipv6s = resolve_static_nat_v6_targets(&config, dynamic_device_ipv6s, wan_iid);
    lan_ipv6s
        .into_iter()
        .map(|lan_ipv6| RuntimeStaticNatMappingV6Config {
            port_config: config.port_config.clone(),
            lan_ipv6,
            l4_protocols: config.l4_protocols.clone(),
        })
        .collect()
}

fn resolve_static_nat_v6_targets(
    config: &StaticNatMappingV6Config,
    dynamic_device_ipv6s: &HashMap<DBId, HashSet<Ipv6Addr>>,
    wan_iid: u64,
) -> Vec<Ipv6Addr> {
    let local_address = Ipv6Addr::from(wan_iid as u128);
    match config.lan_target.as_ref() {
        Some(StaticNatV6Target::Address { ipv6 }) if ipv6.is_unspecified() => vec![local_address],
        Some(StaticNatV6Target::Address { ipv6 }) if ipv6.is_unique_local() => vec![*ipv6],
        Some(StaticNatV6Target::Address { ipv6 }) => vec![suffix_only_addr(*ipv6)],
        Some(StaticNatV6Target::Local) => vec![local_address],
        Some(StaticNatV6Target::Device { device_ids }) => {
            resolve_device_ipv6s(device_ids, dynamic_device_ipv6s)
        }
        None => vec![],
    }
}

#[derive(Default)]
struct SuffixTargets {
    ula: Option<Ipv6Addr>,
    gua: Option<Ipv6Addr>,
}

fn resolve_device_ipv6s(
    device_ids: &[DBId],
    dynamic_device_ipv6s: &HashMap<DBId, HashSet<Ipv6Addr>>,
) -> Vec<Ipv6Addr> {
    let mut targets_by_suffix = BTreeMap::<u64, SuffixTargets>::new();

    for device_id in device_ids {
        let Some(observed) = dynamic_device_ipv6s.get(device_id) else {
            continue;
        };
        for ip in observed {
            let targets = targets_by_suffix.entry(ipv6_suffix(*ip)).or_default();
            if ip.is_unique_local() {
                keep_min(&mut targets.ula, *ip);
            } else {
                keep_min(&mut targets.gua, *ip);
            }
        }
    }

    targets_by_suffix
        .into_values()
        .filter_map(|targets| targets.ula.or_else(|| targets.gua.map(suffix_only_addr)))
        .collect()
}

fn keep_min(slot: &mut Option<Ipv6Addr>, candidate: Ipv6Addr) {
    if slot.is_none_or(|current| candidate < current) {
        *slot = Some(candidate);
    }
}

fn ipv6_suffix(ip: Ipv6Addr) -> u64 {
    u128::from(ip) as u64
}

fn suffix_only_addr(ip: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from(ipv6_suffix(ip) as u128)
}

crate::impl_repository!(
    StaticNatMappingV6Repository,
    StaticNatMappingV6ConfigModel,
    StaticNatMappingV6ConfigEntity,
    StaticNatMappingV6ConfigActiveModel,
    StaticNatMappingV6Config,
    DBId
);

#[async_trait::async_trait]
impl RepoValidator<StaticNatMappingV6Config> for StaticNatMappingV6Repository {
    fn missing(&self, config: &StaticNatMappingV6Config) -> DbError {
        reject(StaticNatConfigError::NotFound(config.id))
    }

    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &StaticNatMappingV6Config,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn normalize(
        &self,
        links: &crate::wan_link::repository::WanLinkNames<'_>,
        config: &mut StaticNatMappingV6Config,
    ) -> Result<(), DbError> {
        config.wan_iface_name = links.binding(config.wan_link_id).await?;
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &StaticNatMappingV6Config,
    ) -> Result<(), DbError> {
        self.validate_snapshot_batch(txn, std::slice::from_ref(config)).await.map_err(|(_, e)| e)
    }

    async fn validate_snapshot_batch(
        &self,
        txn: &DatabaseTransaction,
        configs: &[StaticNatMappingV6Config],
    ) -> Result<(), (usize, DbError)> {
        let devices = load_devices_for_configs(txn, configs).await.map_err(|e| (0, e))?;
        for (i, config) in configs.iter().enumerate() {
            validate_runtime_target_v6(&devices, config).map_err(|e| (i, e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::domain::static_nat::config6::StaticNatV6PortConfig;
    use sea_orm::prelude::Uuid;

    fn config(target: StaticNatV6Target) -> StaticNatMappingV6Config {
        StaticNatMappingV6Config {
            id: Uuid::new_v4(),
            name: None,
            enable: true,
            remark: String::new(),
            wan_link_id: None,
            wan_iface_name: None,
            port_config: StaticNatV6PortConfig::Ports { ports: vec![53] },
            lan_target: Some(target),
            l4_protocols: vec![17],
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn snapshot_reports_first_missing_device_of_first_active_mapping() {
        use crate::provider::LandscapeDBServiceProvider;
        use landscape_common::database::ServiceConfigError;
        use landscape_common::domain::init::InitConfig;

        let missing = Uuid::new_v4();
        let mut disabled = config(StaticNatV6Target::Device { device_ids: vec![Uuid::new_v4()] });
        disabled.enable = false;
        let cfg = InitConfig {
            static_nat_mappings_v6: vec![
                disabled,
                config(StaticNatV6Target::Device { device_ids: vec![missing, Uuid::new_v4()] }),
                config(StaticNatV6Target::Device { device_ids: vec![Uuid::new_v4()] }),
            ],
            ..Default::default()
        };
        assert!(matches!(
            LandscapeDBServiceProvider::validate_init_config_can_import(cfg).await,
            Err(DbError::Validation(ServiceConfigError::StaticNat(
                StaticNatConfigError::DeviceNotFound(id)
            ))) if id == missing
        ));
    }

    fn addr(prefix: &str, suffix: u64) -> Ipv6Addr {
        let base: Ipv6Addr = prefix.parse().expect("valid prefix");
        Ipv6Addr::from((u128::from(base) & (!0u128 << 64)) | suffix as u128)
    }

    fn ula(suffix: u64) -> Ipv6Addr {
        addr("fd00:1::", suffix)
    }

    fn gua(suffix: u64) -> Ipv6Addr {
        addr("2001:db8:1::", suffix)
    }

    fn suffix_only(suffix: u64) -> Ipv6Addr {
        Ipv6Addr::from(suffix as u128)
    }

    fn cache(entries: Vec<(Uuid, Vec<Ipv6Addr>)>) -> HashMap<DBId, HashSet<Ipv6Addr>> {
        entries.into_iter().map(|(id, ips)| (id, ips.into_iter().collect())).collect()
    }

    fn resolve(
        target: StaticNatV6Target,
        cache: &HashMap<DBId, HashSet<Ipv6Addr>>,
    ) -> Vec<Ipv6Addr> {
        resolve_static_nat_v6_targets(&config(target), cache, 0)
    }

    #[test]
    fn local_and_legacy_unspecified_address_resolve_to_wan_iid() {
        let wan_iid = 0x1234_5678_9abc_def0;
        let expected = Ipv6Addr::from(wan_iid as u128);

        for target in [StaticNatV6Target::Local, StaticNatV6Target::address(Ipv6Addr::UNSPECIFIED)]
        {
            assert_eq!(
                resolve_static_nat_v6_targets(&config(target), &HashMap::new(), wan_iid),
                vec![expected]
            );
        }
    }

    #[test]
    fn suffix_only_address_is_not_replaced_by_wan_iid() {
        let target = "::1234".parse().unwrap();
        assert_eq!(resolve(StaticNatV6Target::address(target), &HashMap::new()), vec![target]);
    }

    #[test]
    fn ula_address_target_keeps_its_prefix() {
        let target = ula(0x1234);
        assert_eq!(resolve(StaticNatV6Target::address(target), &HashMap::new()), vec![target]);
    }

    #[test]
    fn gua_address_target_uses_zero_prefix() {
        let target = gua(0x1234);
        assert_eq!(
            resolve(StaticNatV6Target::address(target), &HashMap::new()),
            vec![suffix_only(0x1234)]
        );
    }

    #[test]
    fn device_target_prefers_ula_over_gua_for_the_same_suffix() {
        let device_id = Uuid::new_v4();
        let cache = cache(vec![(device_id, vec![gua(0x100), ula(0x100)])]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![device_id] }, &cache),
            vec![ula(0x100)]
        );
    }

    #[test]
    fn device_target_uses_zero_prefix_for_gua_only() {
        let device_id = Uuid::new_v4();
        let cache = cache(vec![(device_id, vec![gua(0x100)])]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![device_id] }, &cache),
            vec![suffix_only(0x100)]
        );
    }

    #[test]
    fn device_target_keeps_distinct_suffixes() {
        let device_id = Uuid::new_v4();
        let cache = cache(vec![(device_id, vec![ula(0x100), gua(0x200)])]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![device_id] }, &cache),
            vec![ula(0x100), suffix_only(0x200)]
        );
    }

    #[test]
    fn device_target_picks_the_lowest_ula_for_a_suffix() {
        let device_id = Uuid::new_v4();
        let lower = addr("fd00:1::", 0x100);
        let higher = addr("fd00:2::", 0x100);
        let cache = cache(vec![(device_id, vec![higher, lower])]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![device_id] }, &cache),
            vec![lower]
        );
    }

    #[test]
    fn device_target_merges_multiple_device_ids_by_suffix() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let cache = cache(vec![(first, vec![ula(0x100)]), (second, vec![gua(0x100), gua(0x200)])]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![first, second] }, &cache),
            vec![ula(0x100), suffix_only(0x200)]
        );
    }

    #[test]
    fn device_target_without_observed_addresses_emits_nothing() {
        let device_id = Uuid::new_v4();
        let cache = cache(vec![]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![device_id] }, &cache),
            Vec::<Ipv6Addr>::new()
        );
    }

    #[test]
    fn device_target_ignores_unselected_devices() {
        let selected = Uuid::new_v4();
        let other = Uuid::new_v4();
        let cache = cache(vec![(selected, vec![ula(0x100)]), (other, vec![ula(0x200)])]);

        assert_eq!(
            resolve(StaticNatV6Target::Device { device_ids: vec![selected] }, &cache),
            vec![ula(0x100)]
        );
    }
}
