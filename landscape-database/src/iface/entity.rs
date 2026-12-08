use crate::repository::UpdateActiveModel;
use landscape_common::domain::iface::NetworkIfaceConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBJson, DBTimestamp};

pub type NetIfaceConfigModel = Model;
pub type NetIfaceConfigEntity = Entity;
pub type NetIfaceConfigActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "net_iface_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub name: String,
    pub create_dev_type: DBJson,
    pub controller_name: Option<String>,
    pub zone_type: String,
    pub enable_in_boot: bool,
    pub wifi_mode: String,
    pub xps_rps: Option<DBJson>,
    pub update_at: DBTimestamp,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for NetworkIfaceConfig {
    fn from(entity: Model) -> Self {
        NetworkIfaceConfig {
            name: entity.name,
            create_dev_type: serde_json::from_value(entity.create_dev_type).unwrap(),
            controller_name: entity.controller_name,
            zone_type: serde_json::from_value(serde_json::Value::String(entity.zone_type)).unwrap(),
            enable_in_boot: entity.enable_in_boot,
            wifi_mode: serde_json::from_value(serde_json::Value::String(entity.wifi_mode)).unwrap(),
            xps_rps: entity.xps_rps.and_then(|val| serde_json::from_value(val).ok()),
            update_at: entity.update_at,
        }
    }
}

impl From<NetworkIfaceConfig> for ActiveModel {
    fn from(val: NetworkIfaceConfig) -> Self {
        let mut active = ActiveModel { name: Set(val.name.clone()), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for NetworkIfaceConfig {
    fn update(self, active: &mut ActiveModel) {
        active.create_dev_type = Set(serde_json::to_value(&self.create_dev_type).unwrap());
        active.controller_name = Set(self.controller_name);
        active.zone_type =
            Set(serde_json::to_value(&self.zone_type).unwrap().as_str().unwrap().to_string());
        active.enable_in_boot = Set(self.enable_in_boot);
        active.wifi_mode =
            Set(serde_json::to_value(&self.wifi_mode).unwrap().as_str().unwrap().to_string());
        active.xps_rps = Set(self.xps_rps.and_then(|val| serde_json::to_value(&val).ok()));
        active.update_at = Set(self.update_at);
    }
}
