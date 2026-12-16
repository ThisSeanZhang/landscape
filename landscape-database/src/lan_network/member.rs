use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::LanNetworkMemberConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};

use crate::repository::{TryFromModel, UpdateActiveModel};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "lan_network_members")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub lan_network_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub iface_name: String,
    pub tagged: bool,
    pub update_at: f64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for LanNetworkMemberConfig {
    fn try_from_model(row: Model) -> Result<Self, DbError> {
        Ok(Self {
            lan_network_id: row.lan_network_id,
            iface_name: row.iface_name,
            tagged: row.tagged,
            update_at: row.update_at,
        })
    }
}

impl From<LanNetworkMemberConfig> for ActiveModel {
    fn from(config: LanNetworkMemberConfig) -> Self {
        Self {
            lan_network_id: Set(config.lan_network_id),
            iface_name: Set(config.iface_name),
            tagged: Set(config.tagged),
            update_at: Set(config.update_at),
        }
    }
}

impl UpdateActiveModel<ActiveModel> for LanNetworkMemberConfig {
    fn update(self, active: &mut ActiveModel) {
        active.tagged = Set(self.tagged);
        active.update_at = Set(self.update_at);
    }
}
