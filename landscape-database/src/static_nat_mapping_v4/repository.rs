use std::collections::{HashMap, HashSet};

use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::domain::static_nat::config4::{
    StaticNatMappingV4Config, StaticNatMappingV4RuntimeConfig, StaticNatV4Target,
};
use landscape_common::domain::static_nat::error::StaticNatConfigError;
use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkRuntimeConfig};
use landscape_common::domain::wan::nat::config::NatConfig;
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait};

use super::entity::{
    StaticNatMappingV4ConfigActiveModel, StaticNatMappingV4ConfigEntity,
    StaticNatMappingV4ConfigModel,
};
use crate::DBId;
use crate::enrolled_device::repository::find_devices_by_ids;
use crate::repository::TryFromModel;
use crate::validator::{RepoValidator, reject};
use crate::wan_link::entity::WanLinkConfigEntity;

#[derive(Clone)]
pub struct StaticNatMappingV4Repository {
    db: DatabaseConnection,
}

impl StaticNatMappingV4Repository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn list_runtime_configs_v4(
        &self,
    ) -> Result<Vec<StaticNatMappingV4RuntimeConfig>, DbError> {
        let configs: Vec<StaticNatMappingV4Config> = self.list().await?;
        let devices = load_devices_for_configs(&self.db, &configs).await?;

        Ok(configs
            .into_iter()
            .filter(|config| config.enable)
            .filter_map(|config| resolve_static_nat_mapping_v4_config(config, &devices))
            .collect())
    }

    #[cfg(test)]
    async fn has_dynamic_port_conflict(
        &self,
        config: &StaticNatMappingV4Config,
    ) -> Result<bool, DbError> {
        if !config.enable || config.mapping_pair_ports.is_empty() || config.l4_protocols.is_empty()
        {
            return Ok(false);
        }
        for (_, nat_config) in self.enabled_link_nats().await? {
            for proto in &config.l4_protocols {
                let range = match *proto {
                    6 => &nat_config.tcp_range,
                    17 => &nat_config.udp_range,
                    _ => continue,
                };
                if config
                    .mapping_pair_ports
                    .iter()
                    .any(|pair| pair.wan_port >= range.start && pair.wan_port <= range.end)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Effective dynamic NAT config (`None` ranges filled with the runtime
    /// defaults) of every `nat.enable` wan link, paired with the link's
    /// section iface name.
    pub async fn enabled_link_nats(&self) -> Result<Vec<(String, NatConfig)>, DbError> {
        enabled_link_nats_in(&self.db).await
    }
}

async fn load_devices_for_configs<C: ConnectionTrait>(
    db: &C,
    configs: &[StaticNatMappingV4Config],
) -> Result<HashMap<DBId, EnrolledDevice>, DbError> {
    let mut device_ids = HashSet::new();
    for config in configs {
        if let Some(StaticNatV4Target::Device { device_id }) = config.lan_target.as_ref() {
            device_ids.insert(*device_id);
        }
    }
    find_devices_by_ids(db, device_ids).await
}

async fn validate_runtime_target_v4<C: ConnectionTrait>(
    db: &C,
    config: &StaticNatMappingV4Config,
) -> Result<(), DbError> {
    let devices = load_devices_for_configs(db, std::slice::from_ref(config)).await?;

    if config.enable && !config.l4_protocols.is_empty() {
        match config.lan_target.as_ref() {
            None => return Err(reject(StaticNatConfigError::MissingLanTarget)),
            Some(StaticNatV4Target::Device { device_id }) => {
                let Some(device) = devices.get(device_id) else {
                    return Err(reject(StaticNatConfigError::DeviceNotFound(*device_id)));
                };
                if device.ipv4.is_none() {
                    return Err(reject(StaticNatConfigError::DeviceMissingIpv4(*device_id)));
                }
            }
            Some(StaticNatV4Target::Address { .. } | StaticNatV4Target::Local) => {}
        }
    }

    Ok(())
}

async fn enabled_link_nats_in<C: ConnectionTrait>(
    db: &C,
) -> Result<Vec<(String, NatConfig)>, DbError> {
    let links: Vec<WanLinkConfig> = WanLinkConfigEntity::find()
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(WanLinkConfig::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(links
        .into_iter()
        .filter(|link| link.nat.enable)
        .map(|link| {
            let nat = WanLinkRuntimeConfig::from_config(&link).nat;
            (
                link.section_iface_name().to_string(),
                NatConfig {
                    tcp_range: nat.tcp_range,
                    udp_range: nat.udp_range,
                    icmp_in_range: nat.icmp_in_range,
                },
            )
        })
        .collect())
}

async fn validate_no_static_port_overlap<C: ConnectionTrait>(
    db: &C,
    config: &StaticNatMappingV4Config,
) -> Result<(), DbError> {
    let others: Vec<StaticNatMappingV4Config> = StaticNatMappingV4ConfigEntity::find()
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(StaticNatMappingV4Config::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
    for other in others.iter().filter(|m| m.enable && m.id != config.id) {
        for proto in &config.l4_protocols {
            if !other.l4_protocols.contains(proto) {
                continue;
            }
            for pair in &config.mapping_pair_ports {
                if other.mapping_pair_ports.iter().any(|p| p.wan_port == pair.wan_port) {
                    return Err(reject(StaticNatConfigError::StaticPortConflict {
                        port: pair.wan_port,
                        protocol: *proto,
                        other_id: other.id,
                    }));
                }
            }
        }
    }
    Ok(())
}

fn resolve_static_nat_mapping_v4_config(
    config: StaticNatMappingV4Config,
    devices: &HashMap<DBId, EnrolledDevice>,
) -> Option<StaticNatMappingV4RuntimeConfig> {
    let lan_ipv4 = resolve_static_nat_v4_target(&config, devices)?;
    Some(StaticNatMappingV4RuntimeConfig {
        mapping_pair_ports: config.mapping_pair_ports,
        lan_ipv4,
        l4_protocols: config.l4_protocols,
    })
}

fn resolve_static_nat_v4_target(
    config: &StaticNatMappingV4Config,
    devices: &HashMap<DBId, EnrolledDevice>,
) -> Option<std::net::Ipv4Addr> {
    match config.lan_target.as_ref() {
        Some(StaticNatV4Target::Address { ipv4 }) => Some(*ipv4),
        Some(StaticNatV4Target::Local) => Some(std::net::Ipv4Addr::UNSPECIFIED),
        Some(StaticNatV4Target::Device { device_id }) => {
            let device = devices.get(device_id)?;
            device.lan_network_id?;
            device.ipv4
        }
        None => None,
    }
}

crate::impl_repository!(
    StaticNatMappingV4Repository,
    StaticNatMappingV4ConfigModel,
    StaticNatMappingV4ConfigEntity,
    StaticNatMappingV4ConfigActiveModel,
    StaticNatMappingV4Config,
    DBId
);

#[async_trait::async_trait]
impl RepoValidator<StaticNatMappingV4Config> for StaticNatMappingV4Repository {
    fn missing(&self, config: &StaticNatMappingV4Config) -> DbError {
        reject(StaticNatConfigError::NotFound(config.id))
    }

    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &StaticNatMappingV4Config,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn normalize(
        &self,
        txn: &DatabaseTransaction,
        config: &mut StaticNatMappingV4Config,
    ) -> Result<(), DbError> {
        crate::wan_link::repository::resolve_wan_link_binding(
            txn,
            &mut config.wan_link_id,
            &mut config.wan_iface_name,
        )
        .await?;
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &StaticNatMappingV4Config,
    ) -> Result<(), DbError> {
        validate_runtime_target_v4(txn, config).await?;
        if !config.enable {
            return Ok(());
        }
        validate_no_static_port_overlap(txn, config).await?;
        for (iface_name, nat_config) in enabled_link_nats_in(txn).await? {
            config.validate_no_dynamic_port_overlap(&nat_config).map_err(|e| {
                let mapped = match e {
                    ServiceConfigError::StaticNat(StaticNatConfigError::PortInDynamicRange {
                        port,
                        protocol,
                        start,
                        end,
                        ..
                    }) => ServiceConfigError::StaticNat(StaticNatConfigError::PortConflict {
                        port,
                        iface_name: iface_name.clone(),
                        protocol,
                        start,
                        end,
                    }),
                    other => other,
                };
                DbError::Validation(mapped)
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::static_nat::config::StaticMapPair;
    use landscape_common::domain::static_nat::config4::{
        StaticNatMappingV4Config, StaticNatV4Target,
    };
    use landscape_common::domain::static_nat::error::StaticNatConfigError;
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind, WanLinkNatConfig};
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    async fn insert_wan_nat_link(
        provider: &LandscapeDBServiceProvider,
        attach: &str,
        tcp_range: Option<(u16, u16)>,
        udp_range: Option<(u16, u16)>,
        nat_enable: bool,
    ) {
        provider
            .wan_link_store()
            .upsert_unchecked(WanLinkConfig {
                id: Uuid::new_v4(),
                name: String::new(),
                attach_iface_name: attach.to_string(),
                link_chain_id: 0,
                session: landscape_common::domain::wan::link::WanSessionConfig {
                    kind: WanLinkKind::Ethernet,
                    v4: Default::default(),
                    pd: Default::default(),
                },
                vlan: Default::default(),
                nat: WanLinkNatConfig {
                    enable: nat_enable,
                    tcp_range: tcp_range.map(|(start, end)| start..end),
                    udp_range: udp_range.map(|(start, end)| start..end),
                    icmp_in_range: None,
                },
                firewall: Default::default(),
                mss: Default::default(),
                health_check: Default::default(),
                portal: Default::default(),
                update_at: 0.0,
            })
            .await
            .unwrap();
    }

    fn port_mapping(id: Uuid, enable: bool, wan_port: u16, proto: u8) -> StaticNatMappingV4Config {
        StaticNatMappingV4Config {
            id,
            name: None,
            enable,
            remark: String::new(),
            wan_link_id: None,
            wan_iface_name: None,
            mapping_pair_ports: vec![StaticMapPair { wan_port, lan_port: 80 }],
            lan_target: Some(StaticNatV4Target::address(std::net::Ipv4Addr::new(192, 168, 1, 100))),
            l4_protocols: vec![proto],
            update_at: 0.0,
        }
    }

    fn new_port_mapping(enable: bool, wan_port: u16, proto: u8) -> StaticNatMappingV4Config {
        port_mapping(Uuid::new_v4(), enable, wan_port, proto)
    }

    #[tokio::test]
    async fn conflict_when_wan_port_inside_dynamic_range() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), true)
            .await;

        let result = provider
            .static_nat_mapping_v4_store()
            .has_dynamic_port_conflict(&new_port_mapping(true, 40000, 6))
            .await
            .unwrap();
        assert!(result, "TCP port 40000 should conflict with range 32768-65535");
    }

    #[tokio::test]
    async fn no_conflict_when_wan_port_outside_dynamic_range() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), true)
            .await;

        let result = provider
            .static_nat_mapping_v4_store()
            .has_dynamic_port_conflict(&new_port_mapping(true, 80, 6))
            .await
            .unwrap();
        assert!(!result, "TCP port 80 should not conflict with range 32768-65535");
    }

    #[tokio::test]
    async fn no_conflict_when_link_nat_disabled() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), false)
            .await;

        let result = provider
            .static_nat_mapping_v4_store()
            .has_dynamic_port_conflict(&new_port_mapping(true, 40000, 6))
            .await
            .unwrap();
        assert!(!result, "disabled NAT should not cause conflict");
    }

    #[tokio::test]
    async fn default_dynamic_range_used_when_range_is_none() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", None, None, true).await;

        let repo = provider.static_nat_mapping_v4_store();
        assert!(repo.has_dynamic_port_conflict(&new_port_mapping(true, 40000, 6)).await.unwrap());
        assert!(!repo.has_dynamic_port_conflict(&new_port_mapping(true, 80, 6)).await.unwrap());
    }

    #[tokio::test]
    async fn conflict_matches_correct_protocol_range() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((10000, 20000)), true)
            .await;

        let result = provider
            .static_nat_mapping_v4_store()
            .has_dynamic_port_conflict(&new_port_mapping(true, 15000, 17))
            .await
            .unwrap();
        assert!(result, "UDP port 15000 should conflict with UDP range 10000-20000");
    }

    #[tokio::test]
    async fn no_conflict_when_protocol_range_mismatch() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((10000, 20000)), true)
            .await;

        let result = provider
            .static_nat_mapping_v4_store()
            .has_dynamic_port_conflict(&new_port_mapping(true, 40000, 17))
            .await
            .unwrap();
        assert!(!result, "UDP port 40000 should not conflict with UDP range 10000-20000");
    }

    #[tokio::test]
    async fn boundary_port_triggers_conflict() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), true)
            .await;

        let result = provider
            .static_nat_mapping_v4_store()
            .has_dynamic_port_conflict(&new_port_mapping(true, 32768, 6))
            .await
            .unwrap();
        assert!(result, "port at range start should be detected");
    }

    #[tokio::test]
    async fn insert_rejects_port_inside_enabled_link_range() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), true)
            .await;

        let result =
            provider.static_nat_mapping_v4_store().insert(new_port_mapping(true, 40000, 6)).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::StaticNat(
                StaticNatConfigError::PortConflict {
                    port: 40000,
                    ref iface_name,
                    protocol: 6,
                    start: 32768,
                    end: 65535,
                }
            ))) if iface_name == "wan0"
        ));
    }

    #[tokio::test]
    async fn insert_allows_port_when_link_nat_disabled() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), false)
            .await;

        provider
            .static_nat_mapping_v4_store()
            .insert(new_port_mapping(true, 40000, 6))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn disabled_mapping_skips_conflict_checks() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        insert_wan_nat_link(&provider, "wan0", Some((32768, 65535)), Some((32768, 65535)), true)
            .await;

        provider
            .static_nat_mapping_v4_store()
            .insert(new_port_mapping(false, 40000, 6))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn duplicate_wan_port_with_enabled_mapping_rejected() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.static_nat_mapping_v4_store();
        let existing = repo.upsert_unchecked(new_port_mapping(true, 8080, 6)).await.unwrap().new;

        let result = repo.insert(new_port_mapping(true, 8080, 6)).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::StaticNat(
                StaticNatConfigError::StaticPortConflict {
                    port: 8080,
                    protocol: 6,
                    other_id,
                }
            ))) if other_id == existing.id
        ));
    }

    #[tokio::test]
    async fn duplicate_wan_port_with_other_protocol_allowed() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.static_nat_mapping_v4_store();
        repo.upsert_unchecked(new_port_mapping(true, 8080, 6)).await.unwrap();

        repo.insert(new_port_mapping(true, 8080, 17)).await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_wan_port_with_disabled_mapping_allowed() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.static_nat_mapping_v4_store();
        repo.upsert_unchecked(new_port_mapping(false, 8080, 6)).await.unwrap();

        repo.insert(new_port_mapping(true, 8080, 6)).await.unwrap();
    }

    #[tokio::test]
    async fn mapping_update_keeps_own_port() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.static_nat_mapping_v4_store();
        let id = Uuid::new_v4();
        repo.upsert_unchecked(port_mapping(id, true, 8080, 6)).await.unwrap();

        let mut stored = repo.find_by_id(id).await.unwrap().unwrap();
        stored.remark = "updated".to_string();
        repo.update(stored).await.unwrap();
    }

    fn mapping(
        wan_link_id: Option<Uuid>,
        wan_iface_name: Option<&str>,
    ) -> StaticNatMappingV4Config {
        StaticNatMappingV4Config {
            id: Uuid::new_v4(),
            name: None,
            enable: true,
            remark: String::new(),
            wan_link_id,
            wan_iface_name: wan_iface_name.map(str::to_string),
            mapping_pair_ports: vec![StaticMapPair { wan_port: 80, lan_port: 80 }],
            lan_target: Some(StaticNatV4Target::Local),
            l4_protocols: vec![6],
            update_at: 0.0,
        }
    }

    async fn wan_link_setup() -> (LandscapeDBServiceProvider, Uuid) {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let id = Uuid::new_v4();
        provider
            .wan_link_store()
            .upsert_unchecked(landscape_common::domain::wan::link::WanLinkConfig {
                id,
                name: String::new(),
                attach_iface_name: "eth0".to_string(),
                link_chain_id: 0,
                session: landscape_common::domain::wan::link::WanSessionConfig {
                    kind: landscape_common::domain::wan::link::WanLinkKind::Ethernet,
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
            })
            .await
            .unwrap();
        (provider, id)
    }

    #[tokio::test]
    async fn static_nat_binding_blocks_link_removal_until_reassigned() {
        let (provider, id) = wan_link_setup().await;
        let mappings = provider.static_nat_mapping_v4_store();
        let mut mapping = mappings.insert(mapping(Some(id), None)).await.unwrap().new;
        let links = provider.wan_link_store();
        assert!(links.delete_and_get(id).await.is_err());
        mapping.wan_link_id = None;
        mappings.update(mapping).await.unwrap();
        assert!(links.delete_and_get(id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn wan_binding_mirror_is_rewritten_from_the_link() {
        let (provider, link_id) = wan_link_setup().await;

        let saved = provider
            .static_nat_mapping_v4_store()
            .insert(mapping(Some(link_id), Some("stale")))
            .await
            .unwrap()
            .new;
        assert_eq!(saved.wan_iface_name.as_deref(), Some("eth0"));
    }

    #[tokio::test]
    async fn unbound_mapping_clears_the_wan_mirror() {
        let (provider, _) = wan_link_setup().await;

        let saved = provider
            .static_nat_mapping_v4_store()
            .insert(mapping(None, Some("eth0")))
            .await
            .unwrap()
            .new;
        assert_eq!(saved.wan_iface_name, None);
    }

    #[tokio::test]
    async fn unknown_wan_link_binding_is_rejected() {
        let (provider, _) = wan_link_setup().await;

        let result = provider
            .static_nat_mapping_v4_store()
            .insert(mapping(Some(Uuid::new_v4()), Some("eth0")))
            .await;
        assert!(result.is_err(), "an unknown wan_link_id must be rejected");
    }

    #[tokio::test]
    async fn cross_domain_config_error_preserves_its_id_through_insert() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let mut config = new_port_mapping(true, 8080, 6);
        config.lan_target = Some(StaticNatV4Target::Device { device_id: Uuid::new_v4() });

        let result = provider.static_nat_mapping_v4_store().insert(config).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::StaticNat(
                StaticNatConfigError::DeviceNotFound(_)
            )))
        ));
    }
}
