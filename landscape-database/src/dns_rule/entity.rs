use crate::repository::{FlowFilterExpr, TryFromModel, UpdateActiveModel, decode_json};
use landscape_common::database::error::DbError;
use landscape_common::domain::dns::rule::DNSRuleConfig;
use landscape_common::domain::flow::mark::FlowMark;
use landscape_common::domain::flow::qos::QosClass;
use migration::SimpleExpr;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type DNSRuleConfigModel = Model;
pub type DNSRuleConfigEntity = Entity;
pub type DNSRuleConfigActiveModel = ActiveModel;
pub type DNSRuleConfigColumn = Column;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "dns_rule_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    /// 主键 ID
    pub id: DBId,
    pub index: u32,
    pub name: String,
    pub enable: bool,
    pub filter: DBJson,
    pub upstream_id: DBId,
    /// Kept in the table for legacy rows; no longer used by the rule model
    /// (source-address binding moved to the upstream config).
    pub bind_config: DBJson,
    pub mark: u32,
    /// 虽然是 JSON 但是考虑到可能存储较多信息
    #[sea_orm(column_type = "Text")]
    pub source: String,
    pub flow_id: u32,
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

impl TryFromModel<Model> for DNSRuleConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(DNSRuleConfig {
            id: entity.id,
            name: entity.name,
            index: entity.index,
            enable: entity.enable,
            filter: decode_json(entity.filter, "filter")?,
            upstream_id: entity.upstream_id,
            mark: FlowMark::from(entity.mark as u16),
            qos: entity.qos.and_then(|v| u8::try_from(v).ok().and_then(QosClass::from_minor)),
            source: serde_json::from_str(&entity.source).map_err(|e| {
                DbError::database_msg(format!("failed to decode column 'source': {e}"))
            })?,
            flow_id: entity.flow_id,
            update_at: entity.update_at,
        })
    }
}

impl From<DNSRuleConfig> for ActiveModel {
    fn from(val: DNSRuleConfig) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for DNSRuleConfig {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        active.index = Set(self.index);
        active.enable = Set(self.enable);
        active.filter = Set(serde_json::to_value(self.filter).unwrap());
        active.upstream_id = Set(self.upstream_id);
        active.mark = Set(self.mark.into());
        active.source = Set(serde_json::to_string(&self.source).unwrap());
        active.flow_id = Set(self.flow_id);
        active.qos = Set(self.qos.map(|q| q.minor() as i16));
        active.update_at = Set(self.update_at);
    }
}

impl FlowFilterExpr for DNSRuleConfigModel {
    fn get_flow_filter(id: landscape_common::database::FlowId) -> SimpleExpr {
        Column::FlowId.eq(id)
    }
}
