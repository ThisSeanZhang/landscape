use crate::repository::{FlowFilterExpr, TryFromModel, UpdateActiveModel, decode_json};
use landscape_common::database::error::DbError;
use landscape_common::domain::flow::config::{FlowBalanceMode, FlowConfig};
use migration::SimpleExpr;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type FlowConfigModel = Model;
pub type FlowConfigEntity = Entity;
pub type FlowConfigActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "flow_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub enable: bool,
    pub flow_id: u32,
    #[sea_orm(column_type = "Json")]
    pub flow_match_rules: DBJson,
    #[sea_orm(column_type = "Json")]
    pub packet_handle_iface_name: DBJson,
    #[sea_orm(column_type = "Json")]
    pub balance_mode: DBJson,
    pub name: String,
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

impl TryFromModel<Model> for FlowConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(FlowConfig {
            id: entity.id,
            enable: entity.enable,
            flow_id: entity.flow_id,
            flow_match_rules: decode_json(entity.flow_match_rules, "flow_match_rules")?,
            flow_targets: decode_json(entity.packet_handle_iface_name, "packet_handle_iface_name")?,
            balance_mode: FlowBalanceMode::from_db_json(entity.balance_mode),
            name: entity.name,
            remark: entity.remark,
            update_at: entity.update_at,
        })
    }
}

impl From<FlowConfig> for ActiveModel {
    fn from(val: FlowConfig) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for FlowConfig {
    fn update(self, active: &mut ActiveModel) {
        active.enable = Set(self.enable);
        active.flow_id = Set(self.flow_id);
        active.flow_match_rules = Set(serde_json::to_value(self.flow_match_rules).unwrap());
        active.packet_handle_iface_name = Set(serde_json::to_value(self.flow_targets).unwrap());
        active.balance_mode = Set(serde_json::to_value(self.balance_mode).unwrap());
        active.name = Set(self.name);
        active.remark = Set(self.remark);
        active.update_at = Set(self.update_at);
    }
}

impl FlowFilterExpr for FlowConfigModel {
    fn get_flow_filter(id: landscape_common::database::FlowId) -> SimpleExpr {
        Column::FlowId.eq(id)
    }
}
