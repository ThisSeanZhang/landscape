use std::collections::HashMap;
use std::hash::Hash;

use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
use landscape_common::domain::iface::zone::{ZoneAwareConfig, ZoneRequirement};
use landscape_common::domain::iface::{IfaceConfigError, IfaceZoneType, NetworkIfaceConfig};
use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
use sea_orm::{ConnectionTrait, DatabaseTransaction, EntityTrait};

use crate::iface::entity::NetIfaceConfigEntity;
use crate::repository::TryFromModel;
use crate::wan_link::entity::WanLinkConfigEntity;

/// Wraps a domain config error into [`DbError::Validation`].
pub(crate) fn reject(err: impl Into<ServiceConfigError>) -> DbError {
    DbError::Validation(err.into())
}

/// The first two distinct rows owning a key in snapshot order. This suffices
/// to find the first *other* row even when the first row is the candidate.
pub(crate) struct SnapshotOwners<K>(HashMap<K, (usize, Option<usize>)>);

impl<K: Eq + Hash> SnapshotOwners<K> {
    pub(crate) fn new() -> Self {
        Self(HashMap::new())
    }

    pub(crate) fn insert(&mut self, key: K, row: usize) {
        let (first, second) = self.0.entry(key).or_insert((row, None));
        if *first != row && second.is_none() {
            *second = Some(row);
        }
    }

    pub(crate) fn other(&self, key: &K, row: usize) -> Option<usize> {
        let &(first, second) = self.0.get(key)?;
        if first == row { second } else { Some(first) }
    }
}

/// Repository-internal transactional validation and pre-delete hooks.
///
/// Hooks run in a checked write or in a snapshot import
/// against the active write transaction `txn`, so cross-table/cross-row checks
/// and cascade deletes share the exact snapshot and atomicity of the write.
/// Never query `self.db` inside these hooks — always pass `txn` so pooled
/// single-connection in-memory databases cannot deadlock and WAL snapshot
/// upgrades retry cleanly.
#[async_trait::async_trait]
pub(crate) trait RepoValidator<D: Send + Sync>: Send + Sync {
    /// Domain-specific error for an update of a deleted or unknown row.
    fn missing(&self, _config: &D) -> DbError {
        DbError::Validation(ServiceConfigError::NotFound { service_name: "Config" })
    }

    /// Zone-aware domains delegate to [`check_zone`]; non-zone domains return `Ok(())`.
    async fn check_zone(&self, txn: &DatabaseTransaction, config: &D) -> Result<(), DbError>;

    /// Canonicalize before insertion. During restore only earlier tables (notably
    /// WAN links) are available here. Check other references in validate_snapshot.
    async fn normalize(
        &self,
        _links: &crate::wan_link::repository::WanLinkNames<'_>,
        _config: &mut D,
    ) -> Result<(), DbError> {
        Ok(())
    }

    /// Read-only invariants shared by checked writes and complete snapshots.
    /// Ignore the candidate's own key, as it is already present during restore.
    async fn validate_snapshot(
        &self,
        _txn: &DatabaseTransaction,
        _config: &D,
    ) -> Result<(), DbError> {
        Ok(())
    }

    /// During restore, `configs` contains the entire normalized table in input
    /// order. Overrides must preserve zone checks and the first failing index.
    async fn validate_snapshot_batch(
        &self,
        txn: &DatabaseTransaction,
        configs: &[D],
    ) -> Result<(), (usize, DbError)> {
        for (i, config) in configs.iter().enumerate() {
            self.check_zone(txn, config).await.map_err(|e| (i, e))?;
            self.validate_snapshot(txn, config).await.map_err(|e| (i, e))?;
        }
        Ok(())
    }

    /// Additional rules for a change against an existing database. May perform
    /// transactional side effects, so this hook never runs during restore.
    async fn validate_cross(
        &self,
        _txn: &DatabaseTransaction,
        _config: &mut D,
    ) -> Result<(), DbError> {
        Ok(())
    }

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

    check_managed_zone(db, config).await.map(|_| ())
}

/// Return the validated row so carrier-specific checks use the same snapshot.
pub(crate) async fn check_managed_zone<C, D>(
    db: &C,
    config: &D,
) -> Result<NetworkIfaceConfig, DbError>
where
    C: ConnectionTrait,
    D: ZoneAwareConfig,
{
    let iface_name = config.iface_name();
    let iface_config: NetworkIfaceConfig = NetIfaceConfigEntity::find_by_id(iface_name.to_string())
        .one(db)
        .await
        .map_err(DbError::database)?
        .map(NetworkIfaceConfig::try_from_model)
        .transpose()?
        .ok_or_else(|| reject(IfaceConfigError::NotFound(iface_name.to_string())))?;

    let allowed = match D::zone_requirement() {
        ZoneRequirement::WanOnly | ZoneRequirement::WanOrPpp => {
            matches!(iface_config.zone_type, IfaceZoneType::Wan)
        }
        ZoneRequirement::LanOnly => matches!(iface_config.zone_type, IfaceZoneType::Lan),
        ZoneRequirement::LanOrUndefined => {
            matches!(iface_config.zone_type, IfaceZoneType::Lan | IfaceZoneType::Undefined)
        }
    };

    if allowed {
        Ok(iface_config)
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
    let links: Vec<WanLinkConfig> = WanLinkConfigEntity::find()
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(WanLinkConfig::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
    for link in links {
        let WanLinkKind::Pppd { ppp_iface_name, .. } = &link.session.kind else {
            continue;
        };
        if ppp_iface_name != iface_name {
            continue;
        }
        let attach_exists = NetIfaceConfigEntity::find_by_id(link.attach_iface_name)
            .one(db)
            .await
            .map_err(DbError::database)?
            .is_some();
        if attach_exists {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::database::store::InternalConfigStore;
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
            lifecycle: landscape_common::domain::iface::IfaceLifecycle::External,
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
            session: landscape_common::domain::wan::link::WanSessionConfig {
                kind: WanLinkKind::Pppd {
                    ppp_iface_name: ppp.to_string(),
                    peer_id: "peer".to_string(),
                    password: "pass".to_string(),
                    ac: None,
                    plugin: Default::default(),
                },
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

    #[tokio::test]
    async fn ppp_iface_declared_by_a_wan_link_is_accepted() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.iface_store().upsert_unchecked(wan_iface("ens6")).await.unwrap();
        provider
            .wan_link_store()
            .upsert_unchecked(pppd_link("ens6", "ppp-ens6-1i73"))
            .await
            .unwrap();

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
}
