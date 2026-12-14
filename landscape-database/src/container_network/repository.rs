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

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut ContainerNetwork,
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
        provider.container_network_store().upsert(network).await.unwrap();
        provider
            .container_store()
            .upsert(Container {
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
    async fn delete_unreferenced_network_succeeds() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let network = network();
        let network_id = network.id;
        provider.container_network_store().upsert(network).await.unwrap();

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

        repo.upsert(network).await.unwrap();
        let rows = repo.list().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].prefix, 24);
        assert_eq!(rows[0].bridge_config().bridge_name, "br-ld0");
    }
}
