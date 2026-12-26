use crate::DBId;
use crate::provider::LandscapeDBServiceProvider;
use crate::repository::TryFromModel;
use crate::user::entity::UserEntity;
use landscape_common::database::error::DbError;
use landscape_common::system::auth::AuthSigningKey;
use landscape_common::system::auth::UserAccount;
use landscape_common::utils::time::now_ms;
use sea_orm::TransactionTrait;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder, Set,
    entity::prelude::*,
};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "auth_signing_keys")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: DBId,
    pub purpose: String,
    pub secret: String,
    pub is_active: bool,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for AuthSigningKey {
    fn from(row: Model) -> Self {
        Self {
            id: row.id,
            purpose: row.purpose,
            secret: row.secret,
            is_active: row.is_active,
            created_at: row.created_at,
            revoked_at: row.revoked_at,
        }
    }
}

/// Clear all signing keys inside an `InitConfig` restore transaction so that
/// restoring an older backup on the same device invalidates previously minted
/// JWTs and `landscape_api_token` values instead of resurrecting older token versions.
pub(crate) async fn clear(txn: &DatabaseTransaction) -> Result<(), DbError> {
    Entity::delete_many().exec(txn).await.map_err(DbError::database)?;
    Ok(())
}

impl LandscapeDBServiceProvider {
    pub async fn list_auth_signing_keys(
        &self,
        purpose: &str,
    ) -> Result<Vec<AuthSigningKey>, DbError> {
        let rows = Entity::find()
            .filter(Column::Purpose.eq(purpose))
            .order_by_desc(Column::CreatedAt)
            .all(&self.database)
            .await
            .map_err(DbError::database)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn list_valid_auth_signing_keys(
        &self,
        purpose: &str,
    ) -> Result<Vec<AuthSigningKey>, DbError> {
        Self::valid_keys(&self.database, purpose).await
    }

    async fn valid_keys(
        db: &impl ConnectionTrait,
        purpose: &str,
    ) -> Result<Vec<AuthSigningKey>, DbError> {
        let rows = Entity::find()
            .filter(Column::Purpose.eq(purpose))
            .filter(Column::RevokedAt.is_null())
            .order_by_desc(Column::CreatedAt)
            .all(db)
            .await
            .map_err(DbError::database)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn get_active_auth_signing_key(
        &self,
        purpose: &str,
    ) -> Result<Option<AuthSigningKey>, DbError> {
        let row = Entity::find()
            .filter(Column::Purpose.eq(purpose))
            .filter(Column::IsActive.eq(true))
            .filter(Column::RevokedAt.is_null())
            .order_by_desc(Column::CreatedAt)
            .one(&self.database)
            .await
            .map_err(DbError::database)?;
        Ok(row.map(Into::into))
    }

    pub async fn insert_auth_signing_key(
        &self,
        key: AuthSigningKey,
    ) -> Result<AuthSigningKey, DbError> {
        Self::insert_key(&self.database, key).await
    }

    async fn insert_key(
        db: &impl ConnectionTrait,
        key: AuthSigningKey,
    ) -> Result<AuthSigningKey, DbError> {
        ActiveModel {
            id: Set(key.id),
            purpose: Set(key.purpose.clone()),
            secret: Set(key.secret.clone()),
            is_active: Set(key.is_active),
            created_at: Set(key.created_at),
            revoked_at: Set(key.revoked_at),
        }
        .insert(db)
        .await
        .map_err(DbError::database)?;
        Ok(key)
    }

    pub async fn ensure_active_auth_signing_key(
        &self,
        purpose: &str,
        generate_secret: impl FnOnce() -> String,
    ) -> Result<AuthSigningKey, DbError> {
        if let Some(existing) = self.get_active_auth_signing_key(purpose).await? {
            return Ok(existing);
        }
        let key = AuthSigningKey::new_active(purpose, generate_secret());
        self.insert_auth_signing_key(key).await
    }

    /// Keep keys and user versions on the same side of any concurrent restore.
    pub async fn load_auth_snapshot(
        &self,
        purpose: &str,
        generate_secret: impl FnOnce() -> String,
    ) -> Result<(AuthSigningKey, Vec<AuthSigningKey>, Vec<UserAccount>), DbError> {
        let txn = self.database.begin().await.map_err(DbError::database)?;
        let mut keys = Self::valid_keys(&txn, purpose).await?;
        if !keys.iter().any(|key| key.is_active) {
            Self::insert_key(&txn, AuthSigningKey::new_active(purpose, generate_secret())).await?;
            keys = Self::valid_keys(&txn, purpose).await?;
        }
        let active = keys
            .iter()
            .find(|key| key.is_active)
            .cloned()
            .ok_or_else(|| DbError::Internal("Missing active signing key".into()))?;
        let users = UserEntity::find()
            .all(&txn)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(UserAccount::try_from_model)
            .collect::<Result<Vec<_>, _>>()?;
        txn.commit().await.map_err(DbError::database)?;
        Ok((active, keys, users))
    }

    pub async fn revoke_auth_signing_key(&self, id: DBId) -> Result<bool, DbError> {
        let res = Entity::update_many()
            .set(ActiveModel {
                is_active: Set(false),
                revoked_at: Set(Some(now_ms() as i64)),
                ..Default::default()
            })
            .filter(Column::Id.eq(id))
            .filter(Column::RevokedAt.is_null())
            .exec(&self.database)
            .await
            .map_err(DbError::database)?;
        Ok(res.rows_affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use crate::provider::LandscapeDBServiceProvider;
    use landscape_common::system::auth::JWT_SIGNING_KEY_PURPOSE;

    #[tokio::test]
    async fn ensure_and_revoke_signing_key() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let k1 = provider
            .ensure_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE, || "secret-1".into())
            .await
            .unwrap();
        let k1_again = provider
            .ensure_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE, || "secret-2".into())
            .await
            .unwrap();
        assert_eq!(k1.id, k1_again.id);
        assert_eq!(k1_again.secret, "secret-1");

        assert!(provider.revoke_auth_signing_key(k1.id).await.unwrap());
        assert!(
            provider.get_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE).await.unwrap().is_none()
        );
        assert!(
            provider
                .list_valid_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE)
                .await
                .unwrap()
                .is_empty()
        );

        let k2 = provider
            .ensure_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE, || "secret-3".into())
            .await
            .unwrap();
        assert_ne!(k1.id, k2.id);
        assert_eq!(k2.secret, "secret-3");
    }
}
