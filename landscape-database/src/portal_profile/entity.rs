use crate::repository::{TryFromModel, UpdateActiveModel, decode_json};
use crate::{DBId, DBJson, DBTimestamp};
use landscape_common::database::error::DbError;
use landscape_common::domain::wan::link::PortalProfile;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "portal_profiles")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub name: String,
    pub remark: Option<String>,
    pub config: DBJson,
    pub update_at: DBTimestamp,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("remark", &self.remark)
            .field("config", &"<redacted>")
            .field("update_at", &self.update_at)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for PortalProfile {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(Self {
            id: entity.id,
            name: entity.name,
            remark: entity.remark,
            config: decode_json(entity.config, "config")?,
            update_at: entity.update_at,
            expected_linked_wan_ids: None,
        })
    }
}

impl From<PortalProfile> for ActiveModel {
    fn from(val: PortalProfile) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for PortalProfile {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        active.remark = Set(self.remark);
        active.config = Set(serde_json::json!(self.config));
        active.update_at = Set(self.update_at);
    }
}
