use crate::repository::{FlowFilterExpr, TryFromModel, UpdateActiveModel, decode_json};
use landscape_common::database::error::DbError;
use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
use landscape_common::domain::flow::mark::FlowMark;
use landscape_common::domain::flow::qos::QosClass;
use migration::SimpleExpr;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type DstIpRuleConfigModel = Model;
pub type DstIpRuleConfigEntity = Entity;
pub type DstIpRuleConfigActiveModel = ActiveModel;
pub type DstIpRuleConfigColumn = Column;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "dst_ip_rule_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub name: Option<String>,
    pub index: u32,
    pub enable: bool,
    pub mark: u32,
    #[sea_orm(column_type = "Text")]
    pub source: DBJson,
    pub remark: String,
    pub flow_id: u32,
    pub override_dns: bool,
    /// CAKE tin minor (`1..=4`); `NULL` = unclassified.
    pub qos: Option<i16>,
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

impl TryFromModel<Model> for WanIpRuleConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(WanIpRuleConfig {
            id: entity.id,
            name: entity.name,
            index: entity.index,
            enable: entity.enable,
            mark: FlowMark::from(entity.mark as u16),
            qos: entity.qos.and_then(|v| u8::try_from(v).ok().and_then(QosClass::from_minor)),
            source: decode_json(entity.source, "source")?,
            remark: entity.remark,
            flow_id: entity.flow_id,
            override_dns: entity.override_dns,
            update_at: entity.update_at,
        })
    }
}

impl From<WanIpRuleConfig> for ActiveModel {
    fn from(val: WanIpRuleConfig) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for WanIpRuleConfig {
    fn update(self, active: &mut ActiveModel) {
        active.index = Set(self.index);
        active.name = Set(self.name);
        active.enable = Set(self.enable);
        active.mark = Set(self.mark.into());
        active.source = Set(serde_json::to_value(&self.source).unwrap());
        active.remark = Set(self.remark);
        active.flow_id = Set(self.flow_id);
        active.override_dns = Set(self.override_dns);
        active.qos = Set(self.qos.map(|q| q.minor() as i16));
        active.update_at = Set(self.update_at);
    }
}

impl FlowFilterExpr for DstIpRuleConfigModel {
    fn get_flow_filter(id: landscape_common::database::FlowId) -> SimpleExpr {
        Column::FlowId.eq(id)
    }
}
