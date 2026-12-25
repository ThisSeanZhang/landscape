use landscape_common::database::error::DbError;
use landscape_common::system::container::{ContainerApiError, ContainerRegistry};
use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};

use super::entity::{
    Column as ContainerRegistryColumn, ContainerRegistryActiveModel, ContainerRegistryEntity,
    ContainerRegistryModel,
};
use crate::DBId;
use crate::validator::reject;

#[derive(Clone)]
pub struct ContainerRegistryRepository {
    db: DatabaseConnection,
}

impl ContainerRegistryRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    ContainerRegistryRepository,
    ContainerRegistryModel,
    ContainerRegistryEntity,
    ContainerRegistryActiveModel,
    ContainerRegistry,
    DBId
);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<ContainerRegistry> for ContainerRegistryRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &ContainerRegistry,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &ContainerRegistry,
    ) -> Result<(), DbError> {
        let name_taken = ContainerRegistryEntity::find()
            .filter(ContainerRegistryColumn::Name.eq(&config.name))
            .filter(ContainerRegistryColumn::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if name_taken {
            return Err(reject(ContainerApiError::RegistryNameAlreadyExists(config.name.clone())));
        }
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut ContainerRegistry,
    ) -> Result<(), DbError> {
        config.normalize();

        let existing = ContainerRegistryEntity::find_by_id(config.id)
            .one(txn)
            .await
            .map_err(DbError::database)?;

        if config.clear_password {
            config.auth_password = None;
        } else if config.auth_password.as_deref().is_none_or(str::is_empty) {
            config.auth_password = existing.and_then(|old| old.auth_password);
        }
        config.has_password = config.auth_password.as_deref().is_some_and(|s| !s.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::provider::LandscapeDBServiceProvider;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::system::container::{
        ContainerRegistry, ContainerRegistryKind, ContainerRegistryRoute,
    };

    fn sample(name: &str) -> ContainerRegistry {
        ContainerRegistry {
            id: sea_orm::prelude::Uuid::new_v4(),
            name: name.to_string(),
            kind: ContainerRegistryKind::Mirror,
            endpoint: "https://mirror.example.com".to_string(),
            upstream_host: Some("docker.io".to_string()),
            enable: true,
            priority: 10,
            accept_invalid_certs: false,
            route: ContainerRegistryRoute::Flow { flow_id: 2 },
            auth_username: Some("bot".to_string()),
            auth_password: Some("s3cr3t".to_string()),
            has_password: false,
            clear_password: false,
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn insert_update_preserves_and_clears_password_and_rejects_duplicate_name() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.container_registry_store();

        let saved = repo.insert(sample("Mirror A")).await.unwrap().new;
        assert!(saved.has_password);
        assert_eq!(saved.auth_password.as_deref(), Some("s3cr3t"));

        // Duplicate name rejected.
        assert!(matches!(repo.insert(sample("Mirror A")).await, Err(DbError::Validation(_))));

        // Updating without sending auth_password keeps the existing password.
        let mut edit = saved.into_public();
        edit.remark = "edited".to_string();
        let updated = repo.update(edit).await.unwrap().new;
        assert!(updated.has_password);
        assert_eq!(updated.auth_password.as_deref(), Some("s3cr3t"));
        assert_eq!(updated.remark, "edited");

        // Explicit clear_password removes it.
        let mut clear = updated.into_public();
        clear.clear_password = true;
        let cleared = repo.update(clear).await.unwrap().new;
        assert!(!cleared.has_password);
        assert!(cleared.auth_password.is_none());
    }
}
