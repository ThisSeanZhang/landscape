use landscape_common::database::error::DbError;
use landscape_common::system::container::{Container, ContainerApiError, ContainerNetworkMode};
use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};

use super::entity::{
    Column as ContainerColumn, ContainerActiveModel, ContainerEntity, ContainerModel,
};
use crate::DBId;
use crate::container_network::entity::ContainerNetworkEntity;
use crate::validator::reject;

#[derive(Clone)]
pub struct ContainerRepository {
    db: DatabaseConnection,
}

impl ContainerRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    ContainerRepository,
    ContainerModel,
    ContainerEntity,
    ContainerActiveModel,
    Container,
    DBId
);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<Container> for ContainerRepository {
    async fn normalize(
        &self,
        _txn: &DatabaseTransaction,
        config: &mut Container,
    ) -> Result<(), DbError> {
        config.display_name = config
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(())
    }

    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &Container,
    ) -> Result<(), DbError> {
        Ok(())
    }

    /// `network_id` references a persisted `container_networks` row. It is
    /// required in `bridge` mode and forbidden otherwise, and must resolve to
    /// an existing network.
    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &Container,
    ) -> Result<(), DbError> {
        let name_taken = ContainerEntity::find()
            .filter(ContainerColumn::Name.eq(&config.config.name))
            .filter(ContainerColumn::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if name_taken {
            return Err(reject(ContainerApiError::NameAlreadyExists(config.config.name.clone())));
        }

        match config.network_mode {
            ContainerNetworkMode::Bridge => {
                let network_id = config
                    .network_id
                    .ok_or_else(|| reject(ContainerApiError::NetworkIdRequired))?;
                let exists = ContainerNetworkEntity::find_by_id(network_id)
                    .one(txn)
                    .await
                    .map_err(DbError::database)?
                    .is_some();
                if !exists {
                    return Err(reject(ContainerApiError::NetworkNotFound(network_id)));
                }
            }
            ContainerNetworkMode::None | ContainerNetworkMode::Veth => {
                if config.network_id.is_some() {
                    return Err(reject(ContainerApiError::NetworkIdNotAllowed));
                }
            }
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
    use sea_orm::prelude::Uuid;

    fn container(name: &str, mode: ContainerNetworkMode, network_id: Option<Uuid>) -> Container {
        Container {
            id: Uuid::new_v4(),
            enable: true,
            display_name: None,
            config: ContainerConfig {
                name: name.to_string(),
                image: "docker.io/library/busybox:latest".to_string(),
                ..Default::default()
            },
            network_mode: mode,
            network_id,
            ipv4: None,
            host_ipv4: None,
            mac: None,
            remark: String::new(),
            update_at: 0.0,
        }
    }

    fn network() -> ContainerNetwork {
        ContainerNetwork {
            id: Uuid::new_v4(),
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
    async fn bridge_mode_requires_network_id() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let err = provider
            .container_store()
            .insert(container("c1", ContainerNetworkMode::Bridge, None))
            .await
            .unwrap_err();

        assert!(matches!(err, DbError::Validation(_)));
    }

    #[tokio::test]
    async fn bridge_mode_rejects_unknown_network_id() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let err = provider
            .container_store()
            .insert(container("c1", ContainerNetworkMode::Bridge, Some(Uuid::new_v4())))
            .await
            .unwrap_err();

        assert!(matches!(err, DbError::Validation(_)));
    }

    #[tokio::test]
    async fn non_bridge_mode_rejects_network_id() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let err = provider
            .container_store()
            .insert(container("c1", ContainerNetworkMode::Veth, Some(Uuid::new_v4())))
            .await
            .unwrap_err();

        assert!(matches!(err, DbError::Validation(_)));
    }

    #[tokio::test]
    async fn bridge_mode_accepts_existing_network() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let network = network();
        let network_id = network.id;
        provider.container_network_store().upsert_unchecked(network).await.unwrap();

        provider
            .container_store()
            .insert(container("c1", ContainerNetworkMode::Bridge, Some(network_id)))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn upsert_and_roundtrip() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.container_store();

        let container = Container {
            id: sea_orm::prelude::Uuid::new_v4(),
            enable: true,
            display_name: Some("透明代理".to_string()),
            config: ContainerConfig {
                name: "proxy".to_string(),
                image: "docker.io/library/busybox:latest".to_string(),
                ..Default::default()
            },
            network_mode: ContainerNetworkMode::Veth,
            network_id: None,
            ipv4: Some("10.201.0.2".to_string()),
            host_ipv4: Some("10.201.0.1".to_string()),
            mac: None,
            remark: String::new(),
            update_at: 0.0,
        };

        repo.upsert_unchecked(container).await.unwrap();
        let rows = repo.list().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].network_mode, ContainerNetworkMode::Veth);
        assert_eq!(rows[0].ipv4.as_deref(), Some("10.201.0.2"));
        assert_eq!(rows[0].config.name, "proxy");
        assert_eq!(rows[0].display_name.as_deref(), Some("透明代理"));
        assert_eq!(rows[0].display_label(), "透明代理");
    }
}
