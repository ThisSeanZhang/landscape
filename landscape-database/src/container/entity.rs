use crate::repository::{TryFromModel, UpdateActiveModel, decode_json, decode_json_str};
use landscape_common::database::error::DbError;
use landscape_common::system::container::{Container, ContainerConfig};
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type ContainerModel = Model;
pub type ContainerEntity = Entity;
pub type ContainerActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "containers")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub enable: bool,
    pub name: String,
    pub display_name: Option<String>,
    #[sea_orm(column_type = "Json")]
    pub config: DBJson,
    pub network_mode: String,
    pub network_id: Option<DBId>,
    pub ipv4: Option<String>,
    pub host_ipv4: Option<String>,
    pub mac: Option<String>,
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

impl TryFromModel<Model> for Container {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        let mut config: ContainerConfig = decode_json(entity.config, "config")?;
        config.name = entity.name;
        Ok(Container {
            id: entity.id,
            enable: entity.enable,
            display_name: entity.display_name,
            config,
            network_mode: decode_json_str(entity.network_mode, "network_mode")?,
            network_id: entity.network_id,
            ipv4: entity.ipv4,
            host_ipv4: entity.host_ipv4,
            mac: entity.mac,
            remark: entity.remark,
            update_at: entity.update_at,
        })
    }
}

impl From<Container> for ActiveModel {
    fn from(val: Container) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for Container {
    fn update(self, active: &mut ActiveModel) {
        active.enable = Set(self.enable);
        active.name = Set(self.config.name.clone());
        active.display_name = Set(self.display_name);
        active.config = Set(serde_json::to_value(&self.config).unwrap());
        active.network_mode = Set(self.network_mode.as_str().to_string());
        active.network_id = Set(self.network_id);
        active.ipv4 = Set(self.ipv4);
        active.host_ipv4 = Set(self.host_ipv4);
        active.mac = Set(self.mac);
        active.remark = Set(self.remark);
        active.update_at = Set(self.update_at);
    }
}
