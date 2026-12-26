use landscape_common::database::error::DbError;
use landscape_common::domain::wan::shaper::WanLinkShaperConfig;
use landscape_common::domain::wan::shaper::error::WanShaperConfigError;
use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};

use super::entity::{Column, WanLinkShaperActiveModel, WanLinkShaperEntity, WanLinkShaperModel};
use crate::DBId;
use crate::validator::{RepoValidator, reject};
use crate::wan_link::entity::WanLinkConfigEntity;

#[derive(Clone)]
pub struct WanLinkShaperRepository {
    db: DatabaseConnection,
}

impl WanLinkShaperRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    WanLinkShaperRepository,
    WanLinkShaperModel,
    WanLinkShaperEntity,
    WanLinkShaperActiveModel,
    WanLinkShaperConfig,
    DBId
);

#[async_trait::async_trait]
impl RepoValidator<WanLinkShaperConfig> for WanLinkShaperRepository {
    fn missing(&self, config: &WanLinkShaperConfig) -> DbError {
        reject(WanShaperConfigError::NotFound(config.id))
    }

    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &WanLinkShaperConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    /// The shaper references its WAN link by uuid; the link must exist.
    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &WanLinkShaperConfig,
    ) -> Result<(), DbError> {
        if WanLinkConfigEntity::find_by_id(config.link_id)
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_none()
        {
            return Err(reject(WanShaperConfigError::UnknownReference { link_id: config.link_id }));
        }

        // Enforce the one-shaper-per-link rule here as a business validation
        // rather than letting the unique index surface as a raw database error.
        let duplicate = WanLinkShaperEntity::find()
            .filter(Column::LinkId.eq(config.link_id))
            .filter(Column::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if duplicate {
            return Err(reject(WanShaperConfigError::DuplicateLink { link_id: config.link_id }));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use landscape_common::domain::wan::shaper::WanLinkShaperConfig;
    use landscape_common::domain::wan::shaper::error::WanShaperConfigError;
    use sea_orm::prelude::Uuid;

    use crate::DBId;
    use crate::provider::LandscapeDBServiceProvider;

    fn iface(name: &str) -> NetworkIfaceConfig {
        NetworkIfaceConfig::crate_bridge(name.to_string(), Some(IfaceZoneType::Wan))
    }

    fn link(id: Uuid, attach: &str) -> WanLinkConfig {
        WanLinkConfig {
            id,
            name: String::new(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            session: landscape_common::domain::wan::link::WanSessionConfig {
                kind: WanLinkKind::Ethernet,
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

    fn shaper(link_id: DBId) -> WanLinkShaperConfig {
        WanLinkShaperConfig {
            id: Uuid::new_v4(),
            link_id,
            name: String::new(),
            remark: String::new(),
            enable: true,
            egress_kbps: 100_000,
            overhead: None,
            mpu: None,
            diffserv: Default::default(),
            ack_filter: false,
            wash: false,
            update_at: 0.0,
        }
    }

    async fn setup() -> (LandscapeDBServiceProvider, DBId) {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.iface_store().upsert_unchecked(iface("eth0")).await.unwrap();
        let link_id = Uuid::new_v4();
        provider.wan_link_store().upsert_unchecked(link(link_id, "eth0")).await.unwrap();
        (provider, link_id)
    }

    #[tokio::test]
    async fn shaper_for_existing_link_inserts() {
        let (provider, link_id) = setup().await;
        provider.wan_link_shaper_store().insert(shaper(link_id)).await.unwrap();
    }

    #[tokio::test]
    async fn second_shaper_on_same_link_rejected() {
        let (provider, link_id) = setup().await;
        provider.wan_link_shaper_store().insert(shaper(link_id)).await.unwrap();

        let err = provider
            .wan_link_shaper_store()
            .insert(shaper(link_id))
            .await
            .expect_err("one shaper per link");
        assert!(
            matches!(
                err,
                landscape_common::database::error::DbError::Validation(
                    ServiceConfigError::WanShaper(WanShaperConfigError::DuplicateLink { .. })
                )
            ),
            "expected duplicate_link, got {err:?}"
        );
    }

    #[tokio::test]
    async fn shaper_with_unknown_link_rejected() {
        let (provider, _) = setup().await;
        let err = provider
            .wan_link_shaper_store()
            .insert(shaper(Uuid::new_v4()))
            .await
            .expect_err("unknown link must be rejected");
        assert!(
            matches!(
                err,
                landscape_common::database::error::DbError::Validation(
                    ServiceConfigError::WanShaper(WanShaperConfigError::UnknownReference { .. })
                )
            ),
            "expected unknown_reference, got {err:?}"
        );
    }
}
