use crate::repository::{TryFromModel, UpdateActiveModel, decode_json};
use landscape_common::database::error::DbError;
use landscape_common::domain::dns::config::DnsUpstreamConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type DnsUpstreamConfigModel = Model;
pub type DnsUpstreamConfigEntity = Entity;
pub type DnsUpstreamConfigActiveModel = ActiveModel;
pub type DnsUpstreamConfigColumn = Column;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "dns_upstream_configs")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,

    pub name: Option<String>,

    pub remark: String,

    pub mode: DBJson,

    pub ips: DBJson,

    pub port: Option<u16>,

    pub enable_ip_validation: Option<bool>,

    pub use_experimental_pool: Option<bool>,

    /// Source-address binding for connections to this upstream
    pub bind_config: DBJson,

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

/// Model -> DnsUpstreamConfig
impl TryFromModel<Model> for DnsUpstreamConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(DnsUpstreamConfig {
            id: entity.id,
            name: entity.name,
            remark: entity.remark,
            mode: decode_json(entity.mode, "mode")?,
            ips: decode_json(entity.ips, "ips")?,
            port: entity.port,
            update_at: entity.update_at,
            enable_ip_validation: entity.enable_ip_validation,
            use_experimental_pool: entity.use_experimental_pool,
            bind_config: decode_json(entity.bind_config, "bind_config")?,
        })
    }
}

/// DnsUpstreamConfig -> ActiveModel
impl From<DnsUpstreamConfig> for ActiveModel {
    fn from(val: DnsUpstreamConfig) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

/// UpdateActiveModel 实现
impl UpdateActiveModel<ActiveModel> for DnsUpstreamConfig {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        active.remark = Set(self.remark);
        active.mode = Set(serde_json::to_value(self.mode).unwrap());
        active.ips = Set(serde_json::to_value(self.ips).unwrap());
        active.port = Set(self.port);
        active.enable_ip_validation = Set(self.enable_ip_validation);
        active.use_experimental_pool = Set(self.use_experimental_pool);
        active.bind_config = Set(serde_json::to_value(self.bind_config).unwrap());
        active.update_at = Set(self.update_at);
    }
}
