use crate::repository::{TryFromModel, UpdateActiveModel};
use landscape_common::database::error::DbError;
use landscape_common::system::container::{
    ContainerRegistry, ContainerRegistryKind, ContainerRegistryRoute,
};
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBJson, DBTimestamp};

pub type ContainerRegistryModel = Model;
pub type ContainerRegistryEntity = Entity;
pub type ContainerRegistryActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "container_registries")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub upstream_host: Option<String>,
    pub enable: bool,
    pub priority: i32,
    pub accept_invalid_certs: bool,
    pub route: DBJson,
    pub auth_username: Option<String>,
    pub auth_password: Option<String>,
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

fn kind_to_str(kind: ContainerRegistryKind) -> &'static str {
    match kind {
        ContainerRegistryKind::Mirror => "mirror",
        ContainerRegistryKind::Registry => "registry",
    }
}

fn kind_from_str(s: &str) -> Result<ContainerRegistryKind, DbError> {
    match s {
        "mirror" => Ok(ContainerRegistryKind::Mirror),
        "registry" => Ok(ContainerRegistryKind::Registry),
        other => Err(DbError::database_msg(format!("invalid container registry kind: {other}"))),
    }
}

impl TryFromModel<Model> for ContainerRegistry {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        let kind = kind_from_str(&entity.kind)?;
        let route: ContainerRegistryRoute = serde_json::from_value(entity.route)
            .map_err(|e| DbError::database_msg(format!("invalid container registry route: {e}")))?;
        let has_password = entity.auth_password.as_deref().is_some_and(|s| !s.is_empty());
        Ok(ContainerRegistry {
            id: entity.id,
            name: entity.name,
            kind,
            endpoint: entity.endpoint,
            upstream_host: entity.upstream_host,
            enable: entity.enable,
            priority: entity.priority,
            accept_invalid_certs: entity.accept_invalid_certs,
            route,
            auth_username: entity.auth_username,
            auth_password: entity.auth_password,
            has_password,
            clear_password: false,
            remark: entity.remark,
            update_at: entity.update_at,
        })
    }
}

impl From<ContainerRegistry> for ActiveModel {
    fn from(val: ContainerRegistry) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for ContainerRegistry {
    fn update(self, active: &mut ActiveModel) {
        let route = serde_json::to_value(&self.route)
            .unwrap_or_else(|_| serde_json::json!({ "mode": "direct" }));
        active.name = Set(self.name);
        active.kind = Set(kind_to_str(self.kind).to_string());
        active.endpoint = Set(self.endpoint);
        active.upstream_host = Set(self.upstream_host);
        active.enable = Set(self.enable);
        active.priority = Set(self.priority);
        active.accept_invalid_certs = Set(self.accept_invalid_certs);
        active.route = Set(route);
        active.auth_username = Set(self.auth_username);
        active.auth_password = Set(self.auth_password);
        active.remark = Set(self.remark);
        active.update_at = Set(self.update_at);
    }
}
