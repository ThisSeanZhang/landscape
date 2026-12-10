use crate::repository::{TryFromModel, UpdateActiveModel};
use crate::{DBId, DBJson, DBTimestamp};
use landscape_common::database::error::DbError;
use landscape_common::domain::wan::shaper::WanLinkShaperConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

pub type WanLinkShaperModel = Model;
pub type WanLinkShaperEntity = Entity;
pub type WanLinkShaperActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "wan_link_shapers")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub link_id: DBId,
    pub name: String,
    pub remark: String,
    pub enable: bool,
    pub egress_kbps: u32,
    pub overhead: Option<i32>,
    pub mpu: Option<u16>,
    pub diffserv: DBJson,
    pub ack_filter: bool,
    pub wash: bool,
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

impl TryFromModel<Model> for WanLinkShaperConfig {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(Self {
            id: entity.id,
            link_id: entity.link_id,
            name: entity.name,
            remark: entity.remark,
            enable: entity.enable,
            egress_kbps: entity.egress_kbps,
            overhead: entity.overhead,
            mpu: entity.mpu,
            diffserv: serde_json::from_value(entity.diffserv).unwrap_or_default(),
            ack_filter: entity.ack_filter,
            wash: entity.wash,
            update_at: entity.update_at,
        })
    }
}

impl From<WanLinkShaperConfig> for ActiveModel {
    fn from(val: WanLinkShaperConfig) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for WanLinkShaperConfig {
    fn update(self, active: &mut ActiveModel) {
        active.link_id = Set(self.link_id);
        active.name = Set(self.name);
        active.remark = Set(self.remark);
        active.enable = Set(self.enable);
        active.egress_kbps = Set(self.egress_kbps);
        active.overhead = Set(self.overhead);
        active.mpu = Set(self.mpu);
        active.diffserv = Set(serde_json::to_value(self.diffserv).unwrap());
        active.ack_filter = Set(self.ack_filter);
        active.wash = Set(self.wash);
        active.update_at = Set(self.update_at);
    }
}
