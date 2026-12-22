use landscape_common::database::error::DbError;
use landscape_common::system::container::{ContainerApiError, ContainerNetwork};
use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};

use super::entity::{
    Column as ContainerNetworkColumn, ContainerNetworkActiveModel, ContainerNetworkEntity,
    ContainerNetworkModel,
};
use crate::DBId;
use crate::container::entity::{Column as ContainerColumn, ContainerEntity};
use crate::validator::reject;

#[derive(Clone)]
pub struct ContainerNetworkRepository {
    db: DatabaseConnection,
}

impl ContainerNetworkRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    ContainerNetworkRepository,
    ContainerNetworkModel,
    ContainerNetworkEntity,
    ContainerNetworkActiveModel,
    ContainerNetwork,
    DBId
);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<ContainerNetwork> for ContainerNetworkRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &ContainerNetwork,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &ContainerNetwork,
    ) -> Result<(), DbError> {
        let name_taken = ContainerNetworkEntity::find()
            .filter(ContainerNetworkColumn::Name.eq(&config.name))
            .filter(ContainerNetworkColumn::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if name_taken {
            return Err(reject(ContainerApiError::NetworkNameAlreadyExists(config.name.clone())));
        }

        let bridge_taken = ContainerNetworkEntity::find()
            .filter(ContainerNetworkColumn::BridgeName.eq(&config.bridge_name))
            .filter(ContainerNetworkColumn::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if bridge_taken {
            return Err(reject(ContainerApiError::BridgeNameAlreadyExists(
                config.bridge_name.clone(),
            )));
        }
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut ContainerNetwork,
    ) -> Result<(), DbError> {
        // If this network is already referenced by containers, allow editing
        // metadata (`name`/`remark`) but reject disabling it or changing its
        // bridge/subnet fields.
        if let Some(existing) = ContainerNetworkEntity::find_by_id(config.id)
            .one(txn)
            .await
            .map_err(DbError::database)?
        {
            let core_changed = (existing.enable && !config.enable)
                || existing.bridge_name != config.bridge_name
                || existing.gateway != config.gateway
                || existing.prefix != config.prefix;
            if core_changed {
                let in_use = ContainerEntity::find()
                    .filter(ContainerColumn::NetworkId.eq(config.id))
                    .one(txn)
                    .await
                    .map_err(DbError::database)?
                    .is_some();
                if in_use {
                    return Err(reject(ContainerApiError::NetworkInUse));
                }
            }
        }

        Ok(())
    }

    /// Reject deletion while any container still references this network.
    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &ContainerNetwork,
    ) -> Result<(), DbError> {
        let in_use = ContainerEntity::find()
            .filter(ContainerColumn::NetworkId.eq(old.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if in_use {
            return Err(reject(ContainerApiError::NetworkInUse));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::provider::LandscapeDBServiceProvider;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::system::container::{
        Container, ContainerConfig, ContainerNetwork, ContainerNetworkMode,
    };

    fn network() -> ContainerNetwork {
        ContainerNetwork {
            id: sea_orm::prelude::Uuid::new_v4(),
            name: "lan0".to_string(),
            enable: true,
            bridge_name: "br-ld0".to_string(),
            gateway: "10.199.0.1".to_string(),
            prefix: 24,
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn delete_rejected_while_referenced_by_container() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let network = network();
        let network_id = network.id;
        provider.container_network_store().upsert_unchecked(network).await.unwrap();
        provider
            .container_store()
            .upsert_unchecked(Container {
                id: sea_orm::prelude::Uuid::new_v4(),
                enable: true,
                config: ContainerConfig {
                    name: "c1".to_string(),
                    image: "docker.io/library/busybox:latest".to_string(),
                    ..Default::default()
                },
                network_mode: ContainerNetworkMode::Bridge,
                network_id: Some(network_id),
                ipv4: None,
                host_ipv4: None,
                mac: None,
                remark: String::new(),
                update_at: 0.0,
            })
            .await
            .unwrap();

        let err = provider.container_network_store().delete_and_get(network_id).await.unwrap_err();

        assert!(matches!(err, DbError::Validation(_)));
    }

    #[tokio::test]
    async fn update_core_fields_rejected_while_referenced_by_container() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let saved = provider.container_network_store().insert(network()).await.unwrap().new;
        let network_id = saved.id;
        provider
            .container_store()
            .upsert_unchecked(Container {
                id: sea_orm::prelude::Uuid::new_v4(),
                enable: true,
                config: ContainerConfig {
                    name: "c1".to_string(),
                    image: "docker.io/library/busybox:latest".to_string(),
                    ..Default::default()
                },
                network_mode: ContainerNetworkMode::Bridge,
                network_id: Some(network_id),
                ipv4: None,
                host_ipv4: None,
                mac: None,
                remark: String::new(),
                update_at: 0.0,
            })
            .await
            .unwrap();

        // Metadata-only update (name/remark) is allowed.
        let mut meta_update = saved.clone();
        meta_update.remark = "updated remark".to_string();
        let saved = provider.container_network_store().update(meta_update).await.unwrap().new;

        // Disabling or changing bridge/gateway/prefix while referenced is rejected.
        let mut disable_update = saved.clone();
        disable_update.enable = false;
        assert!(matches!(
            provider.container_network_store().update(disable_update).await.unwrap_err(),
            DbError::Validation(_)
        ));

        let mut gw_update = saved;
        gw_update.gateway = "10.199.1.1".to_string();
        assert!(matches!(
            provider.container_network_store().update(gw_update).await.unwrap_err(),
            DbError::Validation(_)
        ));
    }

    #[tokio::test]
    async fn reenabling_disabled_referenced_network_succeeds() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let mut net = network();
        net.enable = false;
        let net_id = net.id;
        let saved = provider.container_network_store().insert(net).await.unwrap().new;

        let container = Container {
            id: sea_orm::prelude::Uuid::new_v4(),
            enable: true,
            network_mode: ContainerNetworkMode::Bridge,
            network_id: Some(net_id),
            ipv4: Some("10.199.0.10".to_string()),
            host_ipv4: None,
            mac: None,
            config: ContainerConfig {
                name: "web".to_string(),
                image: "docker.io/library/busybox:latest".to_string(),
                ..Default::default()
            },
            remark: String::new(),
            update_at: 0.0,
        };
        provider.container_store().upsert_unchecked(container).await.unwrap();

        let mut enable_update = saved;
        enable_update.enable = true;
        let reenabled = provider.container_network_store().update(enable_update).await.unwrap().new;
        assert!(reenabled.enable);
    }

    #[tokio::test]
    async fn delete_unreferenced_network_succeeds() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let network = network();
        let network_id = network.id;
        provider.container_network_store().upsert_unchecked(network).await.unwrap();

        let deleted = provider.container_network_store().delete_and_get(network_id).await.unwrap();

        assert!(deleted.is_some());
    }

    #[tokio::test]
    async fn upsert_and_roundtrip() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.container_network_store();

        let network = ContainerNetwork {
            id: sea_orm::prelude::Uuid::new_v4(),
            name: "lan0".to_string(),
            enable: true,
            bridge_name: "br-ld0".to_string(),
            gateway: "10.199.0.1".to_string(),
            prefix: 24,
            remark: String::new(),
            update_at: 0.0,
        };

        repo.upsert_unchecked(network).await.unwrap();
        let rows = repo.list().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].prefix, 24);
        assert_eq!(rows[0].bridge_config().bridge_name, "br-ld0");
    }
}
