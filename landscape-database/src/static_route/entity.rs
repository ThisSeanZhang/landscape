use crate::repository::{TryFromModel, UpdateActiveModel};
use landscape_common::database::error::DbError;
use landscape_common::domain::lan::route::StaticRouteConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::DBTimestamp;

pub type StaticRouteConfigModel = Model;
pub type StaticRouteConfigEntity = Entity;
pub type StaticRouteConfigActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "static_routes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub lan_network_id: Option<Uuid>,
    pub enable: bool,

    pub update_at: DBTimestamp,

    pub next_hop: String,
    pub subnet: String,
    pub sub_prefix: u8,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for StaticRouteConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(StaticRouteConfig {
            lan_network_id: entity.lan_network_id,
            enable: entity.enable,
            update_at: entity.update_at,
            id: entity.id,
            next_hop: entity.next_hop.parse().map_err(DbError::database)?,
            subnet: entity.subnet.parse().map_err(DbError::database)?,
            sub_prefix: entity.sub_prefix,
        })
    }
}

impl From<StaticRouteConfig> for ActiveModel {
    fn from(val: StaticRouteConfig) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for StaticRouteConfig {
    fn update(self, active: &mut ActiveModel) {
        active.enable = Set(self.enable);
        active.update_at = Set(self.update_at);
        active.lan_network_id = Set(self.lan_network_id);
        active.next_hop = Set(self.next_hop.to_string());
        active.subnet = Set(self.subnet.to_string());
        active.sub_prefix = Set(self.sub_prefix);
    }
}
