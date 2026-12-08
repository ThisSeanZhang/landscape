use landscape_common::database::error::DbError;
use sea_orm::{DatabaseConnection, EntityTrait, PaginatorTrait};

use super::entity::{
    GatewayHttpUpstreamActiveModel, GatewayHttpUpstreamEntity, GatewayHttpUpstreamModel,
};
use crate::DBId;

#[derive(Clone)]
pub struct GatewayHttpUpstreamRepository {
    db: DatabaseConnection,
}

impl GatewayHttpUpstreamRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Read every stored row without decoding it. Callers decode with
    /// [`GatewayHttpUpstreamModel::into_config_checked`] so a malformed row is
    /// reported as a config error instead of a storage error.
    pub async fn list_models(&self) -> Result<Vec<GatewayHttpUpstreamModel>, DbError> {
        GatewayHttpUpstreamEntity::find().all(&self.db).await.map_err(DbError::database)
    }

    pub async fn find_model_by_id(
        &self,
        id: DBId,
    ) -> Result<Option<GatewayHttpUpstreamModel>, DbError> {
        GatewayHttpUpstreamEntity::find_by_id(id).one(&self.db).await.map_err(DbError::database)
    }

    pub async fn count(&self) -> Result<u64, DbError> {
        GatewayHttpUpstreamEntity::find().count(&self.db).await.map_err(DbError::database)
    }

    /// Remove a malformed row without deserializing its old JSON payload.
    /// Only initialization recovery uses this path; live changes preflight all rules.
    pub async fn delete_by_id_raw(&self, id: DBId) -> Result<(), DbError> {
        GatewayHttpUpstreamEntity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map_err(DbError::database)?;
        Ok(())
    }
}

crate::impl_repository!(
    GatewayHttpUpstreamRepository,
    GatewayHttpUpstreamModel,
    GatewayHttpUpstreamEntity,
    GatewayHttpUpstreamActiveModel,
    landscape_common::domain::gateway::HttpUpstreamRuleConfig,
    DBId
);

crate::impl_trivial_validator!(
    GatewayHttpUpstreamRepository,
    landscape_common::domain::gateway::HttpUpstreamRuleConfig
);
