use crate::repository::{FlowFilterExpr, TryFromModel, UpdateActiveModel, decode_json};
use landscape_common::database::error::DbError;
use landscape_common::domain::dns::redirect::{DNSRedirectRule, DnsRedirectAnswerMode};
use migration::SimpleExpr;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};
use serde_json;

use crate::{DBId, DBJson, DBTimestamp};

pub type DNSRedirectRuleConfigModel = Model;
pub type DNSRedirectRuleConfigEntity = Entity;
pub type DNSRedirectRuleConfigActiveModel = ActiveModel;
pub type DNSRedirectRuleConfigColumn = Column;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "dns_redirect_rule_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    /// 主键 ID
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,

    pub name: Option<String>,

    /// 备注
    #[sea_orm(column_type = "Text", nullable)]
    pub remark: String,

    /// 是否启用
    pub enable: bool,

    /// 匹配规则 JSON
    pub match_rules: DBJson,

    /// 响应模式
    pub answer_mode: String,

    /// 匹配结果 JSON
    pub result_info: DBJson,

    /// 是否拦截元数据查询（NS/SOA/TXT/MX/CAA）
    pub block_metadata_queries: bool,

    /// 应用的 Flow
    pub apply_flows: DBJson,

    /// 更新时间戳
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

/// 从 Model 转换到 DNSRedirectRule
impl TryFromModel<Model> for DNSRedirectRule {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(DNSRedirectRule {
            id: entity.id,
            name: entity.name,
            remark: entity.remark,
            enable: entity.enable,
            match_rules: decode_json(entity.match_rules, "match_rules")?,
            answer_mode: DnsRedirectAnswerMode::from_db_value(&entity.answer_mode),
            result_info: decode_json(entity.result_info, "result_info")?,
            block_metadata_queries: entity.block_metadata_queries,
            apply_flows: decode_json(entity.apply_flows, "apply_flows")?,
            update_at: entity.update_at,
        })
    }
}

/// 从 DNSRedirectRule 转换到 ActiveModel
impl From<DNSRedirectRule> for ActiveModel {
    fn from(val: DNSRedirectRule) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

/// 更新 ActiveModel 的实现
impl UpdateActiveModel<ActiveModel> for DNSRedirectRule {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        active.remark = Set(self.remark);
        active.enable = Set(self.enable);
        active.match_rules = Set(serde_json::to_value(self.match_rules).unwrap());
        active.answer_mode = Set(self.answer_mode.as_str().to_string());
        active.result_info = Set(serde_json::to_value(self.result_info).unwrap());
        active.block_metadata_queries = Set(self.block_metadata_queries);
        active.apply_flows = Set(serde_json::to_value(self.apply_flows).unwrap());
        active.update_at = Set(self.update_at);
    }
}

impl FlowFilterExpr for DNSRedirectRuleConfigModel {
    fn get_flow_filter(id: landscape_common::database::FlowId) -> SimpleExpr {
        let search_exp = Expr::cust_with_values(
            "EXISTS (SELECT 1 FROM json_each(apply_flows) WHERE json_each.value = ?)",
            vec![Value::Int(Some(id as i32))],
        );
        Column::ApplyFlows
            .is_null()
            .or(Column::ApplyFlows.eq(""))
            .or(Expr::cust("json_array_length(apply_flows) = 0"))
            .or(search_exp)
    }
}
