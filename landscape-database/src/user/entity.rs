use crate::repository::{TryFromModel, UpdateActiveModel};
use landscape_common::database::error::DbError;
use landscape_common::system::auth::UserAccount;
use sea_orm::{ActiveValue::Set, entity::prelude::*};
use serde::{Deserialize, Serialize};

use crate::{DBId, DBTimestamp};

pub type UserModel = Model;
pub type UserEntity = Entity;
pub type UserActiveModel = ActiveModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "users")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub username: String,
    pub nickname: String,
    pub password_hash: String,
    pub is_super_admin: bool,
    pub is_disabled: bool,
    pub must_change_password: bool,
    pub token_version: i64,
    pub remark: String,
    pub created_at: DBTimestamp,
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

impl TryFromModel<Model> for UserAccount {
    fn try_from_model(entity: Model) -> Result<Self, DbError> {
        Ok(UserAccount {
            id: entity.id,
            username: entity.username,
            nickname: entity.nickname,
            password_hash: entity.password_hash,
            is_super_admin: entity.is_super_admin,
            is_disabled: entity.is_disabled,
            must_change_password: entity.must_change_password,
            token_version: entity.token_version,
            remark: entity.remark,
            created_at: entity.created_at,
            update_at: entity.update_at,
        })
    }
}

impl From<UserAccount> for ActiveModel {
    fn from(val: UserAccount) -> Self {
        let mut active = ActiveModel { id: Set(val.id), ..Default::default() };
        val.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for UserAccount {
    fn update(self, active: &mut ActiveModel) {
        active.username = Set(self.username);
        active.nickname = Set(self.nickname);
        active.password_hash = Set(self.password_hash);
        active.is_super_admin = Set(self.is_super_admin);
        active.is_disabled = Set(self.is_disabled);
        active.must_change_password = Set(self.must_change_password);
        active.token_version = Set(self.token_version);
        active.remark = Set(self.remark);
        active.created_at = Set(self.created_at);
        active.update_at = Set(self.update_at);
    }
}
