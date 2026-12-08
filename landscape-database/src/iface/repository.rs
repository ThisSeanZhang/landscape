use landscape_common::{database::error::DbError, domain::iface::NetworkIfaceConfig};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};

use crate::iface::entity::Column;

use super::entity::{NetIfaceConfigActiveModel, NetIfaceConfigEntity, NetIfaceConfigModel};

#[derive(Clone)]
pub struct NetIfaceRepository {
    db: DatabaseConnection,
}

impl NetIfaceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn get_all_wan_iface(&self) -> Result<Vec<NetworkIfaceConfig>, DbError> {
        use crate::repository::{Repository, TryFromModel};
        let result = NetIfaceConfigEntity::find()
            .filter(Column::ZoneType.eq("wan"))
            .all(self.db())
            .await
            .map_err(DbError::database)?;

        result.into_iter().map(NetworkIfaceConfig::try_from_model).collect()
    }
}

crate::impl_repository!(
    NetIfaceRepository,
    NetIfaceConfigModel,
    NetIfaceConfigEntity,
    NetIfaceConfigActiveModel,
    NetworkIfaceConfig,
    String
);

crate::impl_trivial_validator!(NetIfaceRepository, NetworkIfaceConfig);
