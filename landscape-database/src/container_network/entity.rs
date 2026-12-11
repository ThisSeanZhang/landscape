use crate::repository::{TryFromModel, UpdateActiveModel};
use landscape_common::database::error::DbError;
use landscape_common::system::container::ContainerNetwork;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBTimestamp};

pub type ContainerNetworkModel = Model;
pub type ContainerNetworkEntity = Entity;
pub type ContainerNetworkActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "container_networks")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub name: String,
    pub enable: bool,
    pub bridge_name: String,
    pub gateway: String,
    pub prefix: u8,
    pub remark: String,
    pub update_at: DBTimestamp,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(mut self, _db: &C, insert: bool) -> Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if insert && self.id.is_not_set() {
            self.id = Set(Uuid::new_v4());
        }
        Ok(self)
    }
}

impl TryFromModel<Model> for ContainerNetwork {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(ContainerNetwork {
            id: entity.id,
            name: entity.name,
            enable: entity.enable,
            bridge_name: entity.bridge_name,
            gateway: entity.gateway,
            prefix: entity.prefix,
            remark: entity.remark,
            update_at: entity.update_at,
        })
    }
}

impl From<ContainerNetwork> for ActiveModel {
    fn from(val: ContainerNetwork) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for ContainerNetwork {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        active.enable = Set(self.enable);
        active.bridge_name = Set(self.bridge_name);
        active.gateway = Set(self.gateway);
        active.prefix = Set(self.prefix);
        active.remark = Set(self.remark);
        active.update_at = Set(self.update_at);
    }
}
