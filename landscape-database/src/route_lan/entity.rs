use crate::repository::{TryFromModel, UpdateActiveModel};
use landscape_common::database::error::DbError;
use landscape_common::domain::lan::route::RouteLanServiceConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBJson, DBTimestamp};

pub type RouteLanServiceConfigModel = Model;
pub type RouteLanServiceConfigEntity = Entity;
pub type RouteLanServiceConfigActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "route_lan_service_configs")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub lan_network_id: Uuid,
    pub enable: bool,

    pub update_at: DBTimestamp,

    pub static_routes: Option<DBJson>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for RouteLanServiceConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(RouteLanServiceConfig {
            lan_network_id: entity.lan_network_id,
            enable: entity.enable,
            update_at: entity.update_at,
            static_routes: entity
                .static_routes
                .map(serde_json::from_value)
                .transpose()
                .ok()
                .flatten(),
        })
    }
}

impl From<RouteLanServiceConfig> for ActiveModel {
    fn from(val: RouteLanServiceConfig) -> Self {
        let mut active = ActiveModel {
            lan_network_id: Set(val.lan_network_id),
            ..Default::default()
        };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for RouteLanServiceConfig {
    fn update(self, active: &mut ActiveModel) {
        active.enable = Set(self.enable);
        active.update_at = Set(self.update_at);
        active.static_routes =
            Set(self.static_routes.map(serde_json::to_value).transpose().ok().flatten());
    }
}
