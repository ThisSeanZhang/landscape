use crate::repository::{TryFromModel, UpdateActiveModel, decode_json};
use landscape_common::database::error::DbError;
use landscape_common::{domain::device::EnrolledDevice, net::MacAddr};
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type EnrolledDeviceModel = Model;
pub type EnrolledDeviceEntity = Entity;
pub type EnrolledDeviceActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "enrolled_devices")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub update_at: DBTimestamp,
    pub lan_network_id: Option<Uuid>,
    pub name: String,
    pub fake_name: Option<String>,
    pub show_in_topology: bool,
    pub icon: DBJson,
    pub remark: Option<String>,
    pub mac: String,
    pub ipv4: Option<String>,
    pub ipv4_int: Option<u32>,
    pub ipv6: Option<String>,
    pub tag: DBJson,
    pub dhcp_custom_options: DBJson,
    pub dhcp_filter_options: DBJson,
    pub hostname: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for EnrolledDevice {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(EnrolledDevice {
            id: entity.id,
            update_at: entity.update_at,
            lan_network_id: entity.lan_network_id,
            name: entity.name,
            fake_name: entity.fake_name,
            show_in_topology: entity.show_in_topology,
            icon: decode_json(entity.icon, "icon")?,
            remark: entity.remark,
            mac: MacAddr::from_str(&entity.mac)
                .ok_or_else(|| DbError::database_msg("failed to decode column 'mac'"))?,
            ipv4: entity
                .ipv4
                .map(|ip| {
                    ip.parse().map_err(|e| {
                        DbError::database_msg(format!("failed to decode column 'ipv4': {e}"))
                    })
                })
                .transpose()?,
            ipv6: entity
                .ipv6
                .map(|ip| {
                    ip.parse().map_err(|e| {
                        DbError::database_msg(format!("failed to decode column 'ipv6': {e}"))
                    })
                })
                .transpose()?,
            tag_ids: decode_json(entity.tag, "tag")?,
            legacy_tags: Vec::new(),
            dhcp_custom_options: serde_json::from_value(entity.dhcp_custom_options)
                .unwrap_or_default(),
            dhcp_filter_options: serde_json::from_value(entity.dhcp_filter_options)
                .unwrap_or_default(),
            hostname: entity.hostname,
        })
    }
}

impl From<EnrolledDevice> for ActiveModel {
    fn from(val: EnrolledDevice) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        update(val, &mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for EnrolledDevice {
    fn update(self, active: &mut ActiveModel) {
        update(self, active);
    }
}

pub(crate) fn update(data: EnrolledDevice, active: &mut ActiveModel) {
    active.update_at = Set(data.update_at);
    active.lan_network_id = Set(data.lan_network_id);
    active.name = Set(data.name);
    active.fake_name = Set(data.fake_name);
    active.show_in_topology = Set(data.show_in_topology);
    active.icon = Set(serde_json::json!(data.icon));
    active.remark = Set(data.remark);
    active.mac = Set(data.mac.to_string());
    active.ipv4 = Set(data.ipv4.map(|ip| ip.to_string()));
    active.ipv4_int = Set(data.ipv4.map(u32::from));
    active.ipv6 = Set(data.ipv6.map(|ip| ip.to_string()));
    active.tag = Set(serde_json::json!(data.tag_ids));
    active.dhcp_custom_options =
        Set(serde_json::to_value(&data.dhcp_custom_options)
            .unwrap_or(serde_json::Value::Array(vec![])));
    active.dhcp_filter_options =
        Set(serde_json::to_value(&data.dhcp_filter_options)
            .unwrap_or(serde_json::Value::Array(vec![])));
    active.hostname = Set(data.hostname);
}
