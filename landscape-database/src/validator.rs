use std::collections::{HashMap, HashSet};

use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
use landscape_common::database::validator::ValidatableConfig;
use landscape_common::domain::iface::zone::{ZoneAwareConfig, ZoneRequirement};
use landscape_common::domain::iface::{
    IfaceConfigError, IfaceZoneType, NetworkIfaceConfig, VlanProto,
};
use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
use sea_orm::{ConnectionTrait, DatabaseTransaction, EntityTrait};

use crate::iface::entity::NetIfaceConfigEntity;
use crate::wan_link::entity::WanLinkConfigEntity;

/// Wraps a domain config error into [`DbError::Validation`].
pub(crate) fn reject(err: impl Into<ServiceConfigError>) -> DbError {
    DbError::Validation(err.into())
}

/// Order-independent validation for a batch of [`NetworkIfaceConfig`] entries
/// (such as `InitConfig::ifaces`).
pub fn validate_iface_set(ifaces: &[NetworkIfaceConfig]) -> Result<(), ServiceConfigError> {
    let mut seen_names = HashSet::with_capacity(ifaces.len());
    let mut seen_vlans: HashMap<(String, u16, VlanProto), String> = HashMap::new();
    let mut parent_map: HashMap<&str, &str> = HashMap::new();

    for iface in ifaces {
        iface.validate()?;
        if !seen_names.insert(iface.name.as_str()) {
            return Err(IfaceConfigError::DuplicateIfaceConfig { name: iface.name.clone() }.into());
        }
        if let Some(vlan) = iface.vlan_config() {
            let key = (vlan.parent_dev_name.clone(), vlan.vlan_id, vlan.protocol);
            if let Some(existing_name) = seen_vlans.insert(key, iface.name.clone()) {
                return Err(IfaceConfigError::DuplicateVlanTuple {
                    vlan_id: vlan.vlan_id,
                    parent_dev_name: vlan.parent_dev_name.clone(),
                    existing_name,
                }
                .into());
            }
            parent_map.insert(iface.name.as_str(), vlan.parent_dev_name.as_str());
        }
    }

    for &start in parent_map.keys() {
        let mut visited = HashSet::new();
        let mut cursor = start;
        while let Some(&next) = parent_map.get(cursor) {
            if !visited.insert(cursor) || next == start {
                return Err(IfaceConfigError::VlanParentCycle { name: start.to_string() }.into());
            }
            cursor = next;
        }
    }

    Ok(())
}

/// Ensures no managed VLAN interface in `net_iface_configs` depends on `parent_name`.
pub async fn ensure_no_child_vlans<C: ConnectionTrait>(
    db: &C,
    parent_name: &str,
) -> Result<(), DbError> {
    let children = crate::iface::repository::find_child_vlans_in(db, parent_name).await?;
    if let Some(child) = children.first() {
        return Err(reject(IfaceConfigError::HasChildVlans {
            name: parent_name.to_string(),
            child_name: child.name.clone(),
        }));
    }
    Ok(())
}

/// Repository-internal transactional validation and pre-delete hooks.
///
/// All methods run inside [`crate::writer::StoreWriter`]'s `txn_retry_loop!`
/// against the active write transaction `txn`, so cross-table/cross-row checks
/// and cascade deletes share the exact snapshot and atomicity of the write.
/// Never query `self.db` inside these hooks — always pass `txn` so pooled
/// single-connection in-memory databases cannot deadlock and WAL snapshot
/// upgrades retry cleanly.
#[async_trait::async_trait]
pub(crate) trait RepoValidator<D>: Send + Sync {
    /// Zone-aware domains delegate to [`check_zone`]; non-zone domains return `Ok(())`.
    async fn check_zone(&self, txn: &DatabaseTransaction, config: &D) -> Result<(), DbError>;

    /// Cross-table / cross-row validation and normalization inside the write txn.
    /// On retry, `StoreWriter` passes a fresh clone of the caller's input.
    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut D,
    ) -> Result<(), DbError>;

    /// Pre-delete hook inside the delete txn (invoked when the row exists,
    /// before `Entity::delete_by_id`). Can reject deletion (reference checks)
    /// or cascade-delete dependent rows atomically.
    async fn before_delete(&self, _txn: &DatabaseTransaction, _old: &D) -> Result<(), DbError> {
        Ok(())
    }
}

/// Shared zone check: verifies that `config.iface_name()` exists in the iface
/// table and satisfies the domain's [`ZoneRequirement`].
pub(crate) async fn check_zone<C, D>(db: &C, config: &D) -> Result<(), DbError>
where
    C: ConnectionTrait,
    D: ZoneAwareConfig,
{
    let iface_name = config.iface_name();
    let requirement = D::zone_requirement();

    if matches!(requirement, ZoneRequirement::WanOrPpp)
        && ppp_iface_is_declared(db, iface_name).await?
    {
        return Ok(());
    }

    if iface_name == "docker0" && matches!(requirement, ZoneRequirement::LanOnly) {
        return Ok(());
    }

    let iface_config: NetworkIfaceConfig = NetIfaceConfigEntity::find_by_id(iface_name.to_string())
        .one(db)
        .await?
        .map(Into::into)
        .ok_or_else(|| reject(IfaceConfigError::NotFound(iface_name.to_string())))?;

    let allowed = match requirement {
        ZoneRequirement::WanOnly | ZoneRequirement::WanOrPpp => {
            matches!(iface_config.zone_type, IfaceZoneType::Wan)
        }
        ZoneRequirement::LanOnly => matches!(iface_config.zone_type, IfaceZoneType::Lan),
        ZoneRequirement::LanOrUndefined => {
            matches!(iface_config.zone_type, IfaceZoneType::Lan | IfaceZoneType::Undefined)
        }
    };

    if allowed {
        Ok(())
    } else {
        Err(reject(IfaceConfigError::ZoneMismatch {
            service_name: D::service_kind(),
            iface_name: iface_name.to_string(),
        }))
    }
}

/// Whether a pppd WAN link owns `iface_name` as its ppp device, with the
/// link's attach iface still present.
async fn ppp_iface_is_declared<C: ConnectionTrait>(
    db: &C,
    iface_name: &str,
) -> Result<bool, DbError> {
    let links: Vec<WanLinkConfig> =
        WanLinkConfigEntity::find().all(db).await?.into_iter().map(Into::into).collect();
    for link in links {
        let WanLinkKind::Pppd { ppp_iface_name, .. } = &link.kind else {
            continue;
        };
        if ppp_iface_name != iface_name {
            continue;
        }
        let attach_exists =
            NetIfaceConfigEntity::find_by_id(link.attach_iface_name).one(db).await?.is_some();
        if attach_exists {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::iface::zone::ServiceKind;
    use landscape_common::domain::iface::{CreateDevType, NetworkIfaceConfig, WifiMode};
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    struct PppProbe(String);

    impl ZoneAwareConfig for PppProbe {
        fn iface_name(&self) -> &str {
            &self.0
        }
        fn zone_requirement() -> ZoneRequirement {
            ZoneRequirement::WanOrPpp
        }
        fn service_kind() -> ServiceKind {
            ServiceKind::RouteWan
        }
    }

    fn wan_iface(name: &str) -> NetworkIfaceConfig {
        NetworkIfaceConfig {
            name: name.to_string(),
            create_dev_type: CreateDevType::NoNeedToCreate,
            controller_name: None,
            zone_type: IfaceZoneType::Wan,
            enable_in_boot: true,
            wifi_mode: WifiMode::default(),
            xps_rps: None,
            update_at: 0.0,
        }
    }

    fn pppd_link(attach: &str, ppp: &str) -> WanLinkConfig {
        WanLinkConfig {
            id: Uuid::new_v4(),
            name: String::new(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            kind: WanLinkKind::Pppd {
                ppp_iface_name: ppp.to_string(),
                peer_id: "peer".to_string(),
                password: "pass".to_string(),
                ac: None,
                plugin: Default::default(),
            },
            v4: Default::default(),
            pd: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn ppp_iface_declared_by_a_wan_link_is_accepted() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.iface_store().upsert(wan_iface("ens6")).await.unwrap();
        provider.wan_link_store().upsert(pppd_link("ens6", "ppp-ens6-1i73")).await.unwrap();

        let probe = PppProbe("ppp-ens6-1i73".to_string());
        assert!(check_zone(&provider.database(), &probe).await.is_ok());
    }

    #[tokio::test]
    async fn unknown_iface_is_rejected() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let probe = PppProbe("ppp-does-not-exist".to_string());
        assert!(matches!(
            check_zone(&provider.database(), &probe).await,
            Err(DbError::Validation(ServiceConfigError::Iface(IfaceConfigError::NotFound(_))))
        ));
    }

    #[test]
    fn validate_iface_set_is_order_independent_and_catches_cycles() {
        let inner = NetworkIfaceConfig::crate_vlan(
            "eth0.100.200".to_string(),
            "eth0.100".to_string(),
            200,
            VlanProto::Ieee8021Q,
            Some(IfaceZoneType::Wan),
        );
        let outer = NetworkIfaceConfig::crate_vlan(
            "eth0.100".to_string(),
            "eth0".to_string(),
            100,
            VlanProto::Ieee8021Ad,
            None,
        );
        // Inner VLAN listed before outer VLAN in init.toml must still succeed.
        assert!(validate_iface_set(&[inner, outer]).is_ok());

        let cycle_1 = NetworkIfaceConfig::crate_vlan(
            "vlan_a".to_string(),
            "vlan_b".to_string(),
            10,
            VlanProto::Ieee8021Q,
            None,
        );
        let cycle_2 = NetworkIfaceConfig::crate_vlan(
            "vlan_b".to_string(),
            "vlan_a".to_string(),
            20,
            VlanProto::Ieee8021Q,
            None,
        );
        assert!(matches!(
            validate_iface_set(&[cycle_1, cycle_2]),
            Err(ServiceConfigError::Iface(IfaceConfigError::VlanParentCycle { .. }))
        ));
    }

    #[tokio::test]
    async fn ensure_no_child_vlans_blocks_deleting_referenced_parent() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_vlan(
                "eth0.100".to_string(),
                "eth0".to_string(),
                100,
                VlanProto::Ieee8021Q,
                None,
            ))
            .await
            .unwrap();

        assert!(matches!(
            ensure_no_child_vlans(&provider.database(), "eth0").await,
            Err(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::HasChildVlans { .. }
            )))
        ));
        assert!(ensure_no_child_vlans(&provider.database(), "eth1").await.is_ok());
    }
}
