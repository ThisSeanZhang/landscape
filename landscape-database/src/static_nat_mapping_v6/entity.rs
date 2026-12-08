use landscape_common::database::error::DbError;
use landscape_common::domain::static_nat::config6::{StaticNatMappingV6Config, StaticNatV6Target};
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::DBId;
use crate::DBJson;
use crate::DBTimestamp;
use crate::repository::{TryFromModel, decode_json};

pub type StaticNatMappingV6ConfigModel = Model;
pub type StaticNatMappingV6ConfigEntity = Entity;
pub type StaticNatMappingV6ConfigActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "static_nat_mapping_v6_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub name: Option<String>,
    pub enable: bool,
    pub remark: String,
    pub wan_link_id: Option<DBId>,
    pub wan_iface_name: Option<String>,
    pub port_config: DBJson,
    pub lan_target: Option<DBJson>,
    #[sea_orm(column_name = "lan_ipv6")]
    pub lan_ipv6: Option<String>,
    #[sea_orm(column_name = "l4_protocols")]
    pub l4_protocols: DBJson,
    pub update_at: DBTimestamp,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for StaticNatMappingV6Config {
    fn try_from_model(model: Model) -> Result<Self, DbError> {
        let lan_ipv6 = model.lan_ipv6.and_then(|e| e.parse().ok());
        Ok(StaticNatMappingV6Config {
            id: model.id,
            name: model.name,
            enable: model.enable,
            remark: model.remark,
            port_config: serde_json::from_value(model.port_config).unwrap_or_default(),
            wan_link_id: model.wan_link_id,
            wan_iface_name: model.wan_iface_name,
            lan_target: model
                .lan_target
                .and_then(|target| serde_json::from_value(target).ok())
                .or_else(|| lan_ipv6.map(StaticNatV6Target::address)),
            l4_protocols: decode_json(model.l4_protocols, "l4_protocols")?,
            update_at: model.update_at,
        })
    }
}

impl From<StaticNatMappingV6Config> for ActiveModel {
    fn from(val: StaticNatMappingV6Config) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        crate::repository::UpdateActiveModel::<ActiveModel>::update(val, &mut active);
        active
    }
}

impl crate::repository::UpdateActiveModel<ActiveModel> for StaticNatMappingV6Config {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        active.enable = Set(self.enable);
        active.remark = Set(self.remark);
        active.wan_link_id = Set(self.wan_link_id);
        active.wan_iface_name = Set(self.wan_iface_name);
        active.port_config = Set(serde_json::to_value(&self.port_config).unwrap());
        let (lan_ipv6, lan_target) = address_from_target(self.lan_target.as_ref());
        active.lan_target = Set(lan_target);
        active.lan_ipv6 = Set(lan_ipv6.map(|ip| ip.to_string()));
        active.l4_protocols = Set(serde_json::to_value(&self.l4_protocols).unwrap());
        active.update_at = Set(self.update_at);
    }
}

fn address_from_target(
    lan_target: Option<&StaticNatV6Target>,
) -> (Option<std::net::Ipv6Addr>, Option<serde_json::Value>) {
    match lan_target {
        Some(StaticNatV6Target::Address { ipv6 }) => {
            (Some(*ipv6), Some(serde_json::json!({"t": "address", "ipv6": ipv6.to_string()})))
        }
        Some(StaticNatV6Target::Local) => {
            (Some(std::net::Ipv6Addr::UNSPECIFIED), Some(serde_json::json!({"t": "local"})))
        }
        Some(StaticNatV6Target::Device { device_ids }) => {
            let ids: Vec<String> = device_ids.iter().map(|id| id.to_string()).collect();
            (None, Some(serde_json::json!({"t": "device", "device_ids": ids})))
        }
        None => (None, None),
    }
}
