use std::collections::HashSet;

use crate::provider::LandscapeDBServiceProvider;
use crate::validator::reject;
use landscape_common::database::error::DbError;
use landscape_common::system::auth::{
    AUTH_BOOTSTRAP_SETTING_KEY, AuthBootstrapState, SystemSetting, SystemSettingError,
};
use landscape_common::utils::time::now_ms;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder, Set,
    entity::prelude::*,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "system_settings")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub key: String,
    pub value: Json,
    pub version: i32,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for SystemSetting {
    fn from(row: Model) -> Self {
        Self {
            key: row.key,
            value: row.value,
            version: row.version,
            updated_at: row.updated_at,
        }
    }
}

fn contains_null(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::Array(items) => items.iter().any(contains_null),
        serde_json::Value::Object(map) => map.values().any(contains_null),
        _ => false,
    }
}

fn validate_setting(key: &str, value: &serde_json::Value, version: i32) -> Result<(), DbError> {
    if key.is_empty() || key.len() > 128 || key.trim() != key || key.chars().any(char::is_control) {
        return Err(reject(SystemSettingError::InvalidKey(key.to_string())));
    }
    if version < 1 {
        return Err(reject(SystemSettingError::InvalidVersion(key.to_string())));
    }
    if contains_null(value) {
        return Err(reject(SystemSettingError::NullValueUnsupported(key.to_string())));
    }
    if key == AUTH_BOOTSTRAP_SETTING_KEY
        && serde_json::from_value::<AuthBootstrapState>(value.clone()).is_err()
    {
        return Err(reject(SystemSettingError::InvalidBootstrapState));
    }
    Ok(())
}

pub(crate) fn validate_import(settings: &[SystemSetting]) -> Result<(), DbError> {
    let mut keys = HashSet::new();
    for setting in settings {
        validate_setting(&setting.key, &setting.value, setting.version)?;
        if !keys.insert(setting.key.as_str()) {
            return Err(reject(SystemSettingError::DuplicateKey(setting.key.clone())));
        }
    }
    Ok(())
}

pub(crate) async fn replace(
    txn: &DatabaseTransaction,
    settings: &[SystemSetting],
) -> Result<(), DbError> {
    Entity::delete_many().exec(txn).await.map_err(DbError::database)?;
    for setting in settings {
        let active = ActiveModel {
            key: Set(setting.key.clone()),
            value: Set(setting.value.clone()),
            version: Set(setting.version),
            updated_at: Set(setting.updated_at),
        };
        active.insert(txn).await.map_err(DbError::database)?;
    }
    Ok(())
}

impl LandscapeDBServiceProvider {
    pub async fn get_system_setting(&self, key: &str) -> Result<Option<SystemSetting>, DbError> {
        let row = Entity::find_by_id(key.to_string())
            .one(&self.database)
            .await
            .map_err(DbError::database)?;
        Ok(row.map(Into::into))
    }

    pub async fn get_system_setting_typed<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<(T, i32)>, DbError> {
        let Some(row) = self.get_system_setting(key).await? else {
            return Ok(None);
        };
        let value = serde_json::from_value(row.value).map_err(DbError::database)?;
        Ok(Some((value, row.version)))
    }

    pub async fn list_system_settings(&self) -> Result<Vec<SystemSetting>, DbError> {
        let rows = Entity::find()
            .order_by_asc(Column::Key)
            .all(&self.database)
            .await
            .map_err(DbError::database)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn upsert_system_setting_typed<T: Serialize>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<SystemSetting, DbError> {
        let json = serde_json::to_value(value).map_err(DbError::database)?;
        self.upsert_system_setting(key, json).await
    }

    pub async fn upsert_system_setting(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Result<SystemSetting, DbError> {
        validate_setting(key, &value, 1)?;
        let now = now_ms() as i64;
        if let Some(existing) = self.get_system_setting(key).await? {
            let next_version = existing.version.saturating_add(1);
            let next_updated_at = now.max(existing.updated_at.saturating_add(1));
            let res = Entity::update_many()
                .set(ActiveModel {
                    value: Set(value.clone()),
                    version: Set(next_version),
                    updated_at: Set(next_updated_at),
                    ..Default::default()
                })
                .filter(Column::Key.eq(key))
                .filter(Column::Version.eq(existing.version))
                .exec(&self.database)
                .await
                .map_err(DbError::database)?;
            if res.rows_affected == 0 {
                return Err(DbError::Conflict);
            }
            Ok(SystemSetting {
                key: key.to_string(),
                value,
                version: next_version,
                updated_at: next_updated_at,
            })
        } else {
            let setting = SystemSetting {
                key: key.to_string(),
                value: value.clone(),
                version: 1,
                updated_at: now,
            };
            ActiveModel {
                key: Set(setting.key.clone()),
                value: Set(value),
                version: Set(setting.version),
                updated_at: Set(setting.updated_at),
            }
            .insert(&self.database)
            .await
            .map_err(DbError::database)?;
            Ok(setting)
        }
    }

    pub async fn compare_and_swap_system_setting(
        &self,
        key: &str,
        expected_version: i32,
        value: serde_json::Value,
    ) -> Result<SystemSetting, DbError> {
        validate_setting(key, &value, expected_version)?;
        let now = now_ms() as i64;
        let next_version = expected_version.saturating_add(1);
        let res = Entity::update_many()
            .set(ActiveModel {
                value: Set(value.clone()),
                version: Set(next_version),
                updated_at: Set(now),
                ..Default::default()
            })
            .filter(Column::Key.eq(key))
            .filter(Column::Version.eq(expected_version))
            .exec(&self.database)
            .await
            .map_err(DbError::database)?;
        if res.rows_affected == 0 {
            return Err(DbError::Conflict);
        }
        Ok(SystemSetting {
            key: key.to_string(),
            value,
            version: next_version,
            updated_at: now,
        })
    }

    pub async fn delete_system_setting(&self, key: &str) -> Result<bool, DbError> {
        let res = Entity::delete_by_id(key.to_string())
            .exec(&self.database)
            .await
            .map_err(DbError::database)?;
        Ok(res.rows_affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use crate::provider::LandscapeDBServiceProvider;
    use landscape_common::database::error::DbError;
    use landscape_common::system::auth::{
        AUTH_BOOTSTRAP_SETTING_KEY, AuthBootstrapSource, AuthBootstrapState,
    };

    #[tokio::test]
    async fn crud_and_optimistic_lock() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        assert!(provider.get_system_setting(AUTH_BOOTSTRAP_SETTING_KEY).await.unwrap().is_none());

        let state = AuthBootstrapState::new(AuthBootstrapSource::Generated);
        let saved =
            provider.upsert_system_setting_typed(AUTH_BOOTSTRAP_SETTING_KEY, &state).await.unwrap();
        assert_eq!(saved.version, 1);

        let (loaded, ver): (AuthBootstrapState, i32) =
            provider.get_system_setting_typed(AUTH_BOOTSTRAP_SETTING_KEY).await.unwrap().unwrap();
        assert_eq!(loaded, state);
        assert_eq!(ver, 1);

        let next = AuthBootstrapState::new(AuthBootstrapSource::WebInit);
        let updated = provider
            .compare_and_swap_system_setting(
                AUTH_BOOTSTRAP_SETTING_KEY,
                1,
                serde_json::to_value(&next).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(updated.version, 2);

        let stale = provider
            .compare_and_swap_system_setting(
                AUTH_BOOTSTRAP_SETTING_KEY,
                1,
                serde_json::to_value(&next).unwrap(),
            )
            .await;
        assert!(matches!(stale, Err(DbError::Conflict)));

        assert!(provider.delete_system_setting(AUTH_BOOTSTRAP_SETTING_KEY).await.unwrap());
        assert!(provider.get_system_setting(AUTH_BOOTSTRAP_SETTING_KEY).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_null_values_and_invalid_bootstrap_payload() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let null_err = provider
            .upsert_system_setting("custom.key", serde_json::json!({"nested": null}))
            .await
            .unwrap_err();
        assert!(matches!(null_err, DbError::Validation(_)));

        let bad_bootstrap = provider
            .upsert_system_setting(AUTH_BOOTSTRAP_SETTING_KEY, serde_json::json!({"bad": true}))
            .await
            .unwrap_err();
        assert!(matches!(bad_bootstrap, DbError::Validation(_)));
    }
}
