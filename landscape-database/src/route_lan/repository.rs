use landscape_common::domain::lan::route::RouteLanServiceConfig;
use sea_orm::DatabaseConnection;

use super::entity::{
    RouteLanServiceConfigActiveModel, RouteLanServiceConfigEntity, RouteLanServiceConfigModel,
};

#[derive(Clone)]
pub struct RouteLanServiceRepository {
    db: DatabaseConnection,
}

impl RouteLanServiceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    RouteLanServiceRepository,
    RouteLanServiceConfigModel,
    RouteLanServiceConfigEntity,
    RouteLanServiceConfigActiveModel,
    RouteLanServiceConfig,
    crate::DBId
);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<RouteLanServiceConfig> for RouteLanServiceRepository {
    async fn check_zone(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        config: &RouteLanServiceConfig,
    ) -> Result<(), landscape_common::database::error::DbError> {
        crate::lan_network::repository::require_network(txn, config.lan_network_id).await
    }

    async fn validate_cross(
        &self,
        _: &sea_orm::DatabaseTransaction,
        _: &mut RouteLanServiceConfig,
    ) -> Result<(), landscape_common::database::error::DbError> {
        Ok(())
    }
}
