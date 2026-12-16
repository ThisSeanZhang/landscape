use landscape_common::domain::lan::route::StaticRouteConfig;
use sea_orm::DatabaseConnection;

use super::entity::{
    StaticRouteConfigActiveModel, StaticRouteConfigEntity, StaticRouteConfigModel,
};

#[derive(Clone)]
pub struct StaticRouteRepository {
    db: DatabaseConnection,
}

impl StaticRouteRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    StaticRouteRepository,
    StaticRouteConfigModel,
    StaticRouteConfigEntity,
    StaticRouteConfigActiveModel,
    StaticRouteConfig,
    crate::DBId
);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<StaticRouteConfig> for StaticRouteRepository {
    async fn check_zone(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        config: &StaticRouteConfig,
    ) -> Result<(), landscape_common::database::error::DbError> {
        if let Some(id) = config.lan_network_id {
            crate::lan_network::repository::require_network(txn, id).await?;
        }
        Ok(())
    }

    async fn validate_cross(
        &self,
        _: &sea_orm::DatabaseTransaction,
        _: &mut StaticRouteConfig,
    ) -> Result<(), landscape_common::database::error::DbError> {
        Ok(())
    }
}
