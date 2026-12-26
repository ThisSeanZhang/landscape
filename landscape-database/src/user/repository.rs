use landscape_common::database::error::DbError;
use landscape_common::database::repository::LandscapeDBStore;
use landscape_common::database::validator::ValidatableConfig;
use landscape_common::system::auth::{
    AUTH_BOOTSTRAP_SETTING_KEY, AuthBootstrapSource, AuthBootstrapState, UserAccount,
    UserConfigError,
};
use landscape_common::utils::time::{get_f64_timestamp, now_ms};
use landscape_common::{DEFAULT_ADMIN_NICKNAME, DEFAULT_ADMIN_USERNAME};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait,
};

use super::entity::{Column as UserColumn, UserActiveModel, UserEntity, UserModel};
use crate::DBId;
use crate::auth_signing_keys::{Column as SigningKeyColumn, Entity as SigningKeyEntity};
use crate::iface::entity::Entity as NetIfaceEntity;
use crate::lan_network::entity::Entity as LanNetworkEntity;
use crate::provider::LandscapeDBServiceProvider;
use crate::repository::TryFromModel;
use crate::system_settings::{
    ActiveModel as SystemSettingActiveModel, Column as SystemSettingColumn,
    Entity as SystemSettingEntity,
};
use crate::validator::reject;
use crate::wan_link::entity::Entity as WanLinkEntity;

fn checked_next_token_version(current: i64) -> Result<i64, DbError> {
    current
        .checked_add(1)
        .filter(|&next| next < i64::MAX)
        .ok_or_else(|| reject(UserConfigError::InvalidTokenVersion))
}

/// Check inside an open write transaction whether this DB contains ONLY
/// pre-boot CLI-provisioned auth state (no signing keys, no network tables).
pub(crate) async fn is_auth_only_preprovisioned_in_tx(
    txn: &DatabaseTransaction,
) -> Result<bool, DbError> {
    use landscape_common::system::auth::JWT_SIGNING_KEY_PURPOSE;
    let Some(setting) = SystemSettingEntity::find_by_id(AUTH_BOOTSTRAP_SETTING_KEY.to_string())
        .one(txn)
        .await
        .map_err(DbError::database)?
    else {
        return Ok(false);
    };
    let Ok(state) = serde_json::from_value::<AuthBootstrapState>(setting.value) else {
        return Ok(false);
    };
    if state.source != AuthBootstrapSource::Cli {
        return Ok(false);
    }
    let key_count = SigningKeyEntity::find()
        .filter(SigningKeyColumn::Purpose.eq(JWT_SIGNING_KEY_PURPOSE))
        .count(txn)
        .await
        .map_err(DbError::database)?;
    if key_count > 0 {
        return Ok(false);
    }
    if UserEntity::find().count(txn).await.map_err(DbError::database)? == 0 {
        return Ok(false);
    }
    let iface_count = NetIfaceEntity::find().count(txn).await.map_err(DbError::database)?;
    let lan_count = LanNetworkEntity::find().count(txn).await.map_err(DbError::database)?;
    let wan_count = WanLinkEntity::find().count(txn).await.map_err(DbError::database)?;
    Ok(iface_count == 0 && lan_count == 0 && wan_count == 0)
}

#[derive(Clone)]
pub struct UserRepository {
    db: DatabaseConnection,
}

#[derive(Debug, Clone)]
pub enum CliResetTxOutcome {
    Saved { user: UserAccount, created: bool },
    UserNotFound(String),
    NoEnabledAdmin,
}

impl UserRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn find_by_username(&self, username: &str) -> Result<Option<UserAccount>, DbError> {
        let row = UserEntity::find()
            .filter(UserColumn::Username.eq(username))
            .one(&self.db)
            .await
            .map_err(DbError::database)?;
        row.map(UserAccount::try_from_model).transpose()
    }

    pub async fn count(&self) -> Result<u64, DbError> {
        UserEntity::find().count(&self.db).await.map_err(DbError::database)
    }

    pub async fn find_first_super_admin(&self) -> Result<Option<UserAccount>, DbError> {
        let row = UserEntity::find()
            .filter(UserColumn::IsSuperAdmin.eq(true))
            .filter(UserColumn::IsDisabled.eq(false))
            .order_by_asc(UserColumn::CreatedAt)
            .order_by_asc(UserColumn::Username)
            .one(&self.db)
            .await
            .map_err(DbError::database)?;
        row.map(UserAccount::try_from_model).transpose()
    }

    /// List recovery choices without loading password hashes or disabled accounts.
    pub async fn enabled_admin_names(&self) -> Result<Vec<(DBId, String)>, DbError> {
        UserEntity::find()
            .select_only()
            .columns([UserColumn::Id, UserColumn::Username])
            .filter(UserColumn::IsSuperAdmin.eq(true))
            .filter(UserColumn::IsDisabled.eq(false))
            .order_by_asc(UserColumn::Username)
            .into_tuple()
            .all(&self.db)
            .await
            .map_err(DbError::database)
    }

    /// Update an administrator's password only if the row is still an enabled
    /// administrator at `expected_token_version`, preventing cross-process clobbering
    /// with concurrent CLI password resets. Rejects saturated `i64::MAX` versions.
    pub async fn update_password_cas(
        &self,
        id: DBId,
        expected_token_version: i64,
        new_password_hash: String,
        new_update_at: f64,
    ) -> Result<bool, DbError> {
        let next_version = checked_next_token_version(expected_token_version)?;
        let res = UserEntity::update_many()
            .set(UserActiveModel {
                password_hash: Set(new_password_hash),
                must_change_password: Set(false),
                token_version: Set(next_version),
                update_at: Set(new_update_at),
                ..Default::default()
            })
            .filter(UserColumn::Id.eq(id))
            .filter(UserColumn::TokenVersion.eq(expected_token_version))
            .filter(UserColumn::IsSuperAdmin.eq(true))
            .filter(UserColumn::IsDisabled.eq(false))
            .exec(&self.db)
            .await
            .map_err(DbError::database)?;
        Ok(res.rows_affected > 0)
    }
}

impl LandscapeDBServiceProvider {
    /// The caller must roll back on false so an existing bootstrap record is preserved.
    pub(crate) async fn insert_initial_admin_in_tx(
        txn: &DatabaseTransaction,
        user: UserAccount,
        bootstrap_state: AuthBootstrapState,
    ) -> Result<bool, DbError> {
        ValidatableConfig::validate(&user)?;
        let bootstrap_json = serde_json::to_value(&bootstrap_state).map_err(DbError::database)?;
        let now = now_ms() as i64;

        // Acquire SQLite write lock before reading `users` count.
        SystemSettingEntity::insert(SystemSettingActiveModel {
            key: Set(AUTH_BOOTSTRAP_SETTING_KEY.to_string()),
            value: Set(bootstrap_json),
            version: Set(1),
            updated_at: Set(now),
        })
        .on_conflict(
            OnConflict::column(SystemSettingColumn::Key)
                .update_columns([SystemSettingColumn::Value, SystemSettingColumn::UpdatedAt])
                .to_owned(),
        )
        .exec_without_returning(txn)
        .await
        .map_err(DbError::database)?;

        let existing = UserEntity::find().count(txn).await.map_err(DbError::database)?;
        if existing > 0 {
            return Ok(false);
        }

        let active: UserActiveModel = user.into();
        active.insert(txn).await.map_err(DbError::database)?;
        Ok(true)
    }

    /// Atomically initialize the very first administrator account and persist
    /// `auth.bootstrap` inside a single SQLite write transaction.
    ///
    /// Acquires SQLite's write lock BEFORE counting `users` (by upserting
    /// `system_settings["auth.bootstrap"]`), so concurrent web initializations,
    /// daemon boots, and CLI resets serialize cleanly across processes.
    ///
    /// `before_commit` runs inside the transaction right before `commit()`, so
    /// credential file write failures roll back the DB insert cleanly.
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if a user already existed.
    pub async fn insert_initial_admin_if_empty<F>(
        &self,
        user: UserAccount,
        bootstrap_state: AuthBootstrapState,
        before_commit: F,
    ) -> Result<bool, DbError>
    where
        F: FnOnce() -> Result<(), DbError>,
    {
        let txn = self.database.begin().await.map_err(DbError::database)?;
        let result = Self::insert_initial_admin_in_tx(&txn, user, bootstrap_state).await.and_then(
            |inserted| {
                if inserted {
                    before_commit()?;
                }
                Ok(inserted)
            },
        );

        match result {
            Ok(true) => {
                txn.commit().await.map_err(DbError::database)?;
                Ok(true)
            }
            Ok(false) => {
                let _ = txn.rollback().await;
                Ok(false)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        }
    }

    /// Atomically reset (or create, if `users` is empty) a user's password inside
    /// a single SQLite write transaction with checked `token_version` increment
    /// and `before_commit` credential-file coordination.
    pub async fn cli_reset_password_atomic<F>(
        &self,
        target_user: Option<String>,
        password_hash: String,
        must_change_password: bool,
        enable: bool,
        before_commit: F,
    ) -> Result<CliResetTxOutcome, DbError>
    where
        F: FnOnce(&UserAccount) -> Result<(), DbError>,
    {
        let cli_bootstrap = serde_json::to_value(AuthBootstrapState::new(AuthBootstrapSource::Cli))
            .map_err(DbError::database)?;
        let now = now_ms() as i64;

        let txn = self.database.begin().await.map_err(DbError::database)?;
        let result = async {
            // Acquire SQLite write lock before reading `users` so concurrent CLI resets
            // and WebUI password changes strictly serialize and never collide on `token_version`.
            SystemSettingEntity::insert(SystemSettingActiveModel {
                key: Set(AUTH_BOOTSTRAP_SETTING_KEY.to_string()),
                value: Set(cli_bootstrap),
                version: Set(1),
                updated_at: Set(now),
            })
            .on_conflict(
                OnConflict::column(SystemSettingColumn::Key)
                    .value(
                        SystemSettingColumn::UpdatedAt,
                        sea_orm::sea_query::Expr::col(SystemSettingColumn::UpdatedAt),
                    )
                    .to_owned(),
            )
            .exec_without_returning(&txn)
            .await
            .map_err(DbError::database)?;

            let target = match &target_user {
                Some(username) => UserEntity::find()
                    .filter(UserColumn::Username.eq(username.as_str()))
                    .one(&txn)
                    .await
                    .map_err(DbError::database)?
                    .map(UserAccount::try_from_model)
                    .transpose()?,
                None => UserEntity::find()
                    .filter(UserColumn::IsSuperAdmin.eq(true))
                    .order_by_asc(UserColumn::IsDisabled)
                    .order_by_asc(UserColumn::CreatedAt)
                    .one(&txn)
                    .await
                    .map_err(DbError::database)?
                    .map(UserAccount::try_from_model)
                    .transpose()?,
            };

            let (saved_user, created) = if let Some(mut existing) = target {
                if target_user.is_none() && existing.is_disabled && !enable {
                    return Ok(CliResetTxOutcome::NoEnabledAdmin);
                }
                if enable {
                    existing.is_disabled = false;
                }
                let next_version = checked_next_token_version(existing.token_version)?;
                let next_ts = existing.next_update_at(get_f64_timestamp());
                let res = UserEntity::update_many()
                    .set(UserActiveModel {
                        password_hash: Set(password_hash.clone()),
                        is_disabled: Set(existing.is_disabled),
                        must_change_password: Set(must_change_password),
                        token_version: Set(next_version),
                        update_at: Set(next_ts),
                        ..Default::default()
                    })
                    .filter(UserColumn::Id.eq(existing.id))
                    .filter(UserColumn::TokenVersion.eq(existing.token_version))
                    .exec(&txn)
                    .await
                    .map_err(DbError::database)?;
                if res.rows_affected == 0 {
                    return Err(DbError::Conflict);
                }
                existing.password_hash = password_hash;
                existing.must_change_password = must_change_password;
                existing.token_version = next_version;
                existing.update_at = next_ts;
                (existing, false)
            } else {
                let count = UserEntity::find().count(&txn).await.map_err(DbError::database)?;
                if count > 0 {
                    return Ok(match target_user {
                        Some(name) => CliResetTxOutcome::UserNotFound(name),
                        None => CliResetTxOutcome::NoEnabledAdmin,
                    });
                }
                let username = target_user.unwrap_or_else(|| DEFAULT_ADMIN_USERNAME.to_string());
                let user = UserAccount::new_super_admin(
                    username,
                    DEFAULT_ADMIN_NICKNAME.to_string(),
                    password_hash,
                    must_change_password,
                );
                ValidatableConfig::validate(&user)?;
                let active: UserActiveModel = user.clone().into();
                active.insert(&txn).await.map_err(DbError::database)?;
                (user, true)
            };

            before_commit(&saved_user)?;
            Ok::<CliResetTxOutcome, DbError>(CliResetTxOutcome::Saved { user: saved_user, created })
        }
        .await;

        match result {
            Ok(CliResetTxOutcome::Saved { user, created }) => {
                txn.commit().await.map_err(DbError::database)?;
                Ok(CliResetTxOutcome::Saved { user, created })
            }
            Ok(unsaved) => {
                let _ = txn.rollback().await;
                Ok(unsaved)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        }
    }
}

crate::impl_repository!(UserRepository, UserModel, UserEntity, UserActiveModel, UserAccount, DBId);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<UserAccount> for UserRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &UserAccount,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &UserAccount,
    ) -> Result<(), DbError> {
        let duplicate = UserEntity::find()
            .filter(UserColumn::Username.eq(&config.username))
            .filter(UserColumn::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some();
        if duplicate {
            return Err(reject(UserConfigError::UsernameAlreadyExists(config.username.clone())));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::provider::LandscapeDBServiceProvider;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::system::auth::password::hash_password;
    use landscape_common::system::auth::{AuthBootstrapSource, AuthBootstrapState, UserAccount};

    #[tokio::test]
    async fn insert_lookup_and_reject_duplicate_username() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.user_store();
        let hash = hash_password("Landscape123").unwrap();

        let user = UserAccount::new_super_admin(
            "root".into(),
            "Administrator".into(),
            hash.clone(),
            false,
        );
        repo.insert(user.clone()).await.unwrap();

        assert_eq!(repo.count().await.unwrap(), 1);
        let loaded = repo.find_by_username("root").await.unwrap().unwrap();
        assert_eq!(loaded.id, user.id);
        assert_eq!(loaded.nickname, "Administrator");
        assert!(loaded.is_super_admin);

        let dup = UserAccount::new_super_admin("root".into(), "Other".into(), hash, false);
        let err = repo.insert(dup).await.unwrap_err();
        assert!(matches!(err, DbError::Validation(_)));
    }

    #[tokio::test]
    async fn insert_initial_admin_if_empty_is_atomic_and_rolls_back_on_before_commit_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("init_race.sqlite");
        let p1 = LandscapeDBServiceProvider::file_test_db(&db_path).await;
        let p2 = LandscapeDBServiceProvider::file_test_db(&db_path).await;
        let hash = hash_password("Landscape123").unwrap();

        // File-write failure rolls back DB insert cleanly.
        let failing_user =
            UserAccount::new_super_admin("root".into(), "Admin".into(), hash.clone(), true);
        assert!(
            p1.insert_initial_admin_if_empty(
                failing_user,
                AuthBootstrapState::new(AuthBootstrapSource::Generated),
                || Err(DbError::Io(std::io::Error::other("disk full"))),
            )
            .await
            .is_err()
        );
        assert_eq!(p1.user_store().count().await.unwrap(), 0);

        // Two concurrent initializers on separate connections: exactly one wins.
        let u1 = UserAccount::new_super_admin("alice".into(), "Alice".into(), hash.clone(), false);
        let u2 = UserAccount::new_super_admin("bob".into(), "Bob".into(), hash, false);
        let (r1, r2) = tokio::join!(
            p1.insert_initial_admin_if_empty(
                u1,
                AuthBootstrapState::new(AuthBootstrapSource::WebInit),
                || Ok(())
            ),
            p2.insert_initial_admin_if_empty(
                u2,
                AuthBootstrapState::new(AuthBootstrapSource::Cli),
                || Ok(())
            ),
        );
        assert_eq!([r1.unwrap(), r2.unwrap()].into_iter().filter(|&won| won).count(), 1);
        assert_eq!(p1.user_store().count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn rejects_saturated_token_version_on_validation_and_update() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let hash = hash_password("Landscape123").unwrap();
        let mut user =
            UserAccount::new_super_admin("root".into(), "Admin".into(), hash.clone(), false);
        for exhausted in [i64::MAX - 1, i64::MAX] {
            user.token_version = exhausted;
            assert!(matches!(
                provider.user_store().insert(user.clone()).await,
                Err(DbError::Validation(_))
            ));

            let err = provider
                .user_store()
                .update_password_cas(user.id, exhausted, hash.clone(), 1.0)
                .await
                .unwrap_err();
            assert!(matches!(err, DbError::Validation(_)));
        }
    }

    #[tokio::test]
    async fn cli_reset_only_enables_disabled_admin_with_explicit_consent() {
        use super::CliResetTxOutcome;
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let hash = hash_password("StrongPassword1").unwrap();
        let mut older =
            UserAccount::new_super_admin("older".into(), "Old".into(), hash.clone(), false);
        older.is_disabled = true;
        older.created_at = 1.0;
        store.user_store().insert(older.clone()).await.unwrap();

        let reset = |name, enable| {
            store.cli_reset_password_atomic(name, hash.clone(), false, enable, |_| Ok(()))
        };
        assert!(matches!(reset(None, false).await.unwrap(), CliResetTxOutcome::NoEnabledAdmin));
        let CliResetTxOutcome::Saved { user, .. } =
            reset(Some(older.username.clone()), false).await.unwrap()
        else {
            panic!()
        };
        assert!(user.is_disabled);
        assert!(store.user_store().find_by_username("older").await.unwrap().unwrap().is_disabled);

        let CliResetTxOutcome::Saved { user, .. } = reset(None, true).await.unwrap() else {
            panic!()
        };
        assert_eq!(user.id, older.id);
        assert!(!user.is_disabled);
        assert!(!store.user_store().find_by_username("older").await.unwrap().unwrap().is_disabled);
    }

    #[tokio::test]
    async fn cli_reset_prefers_enabled_admin_even_with_enable() {
        use super::CliResetTxOutcome;
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let hash = hash_password("StrongPassword1").unwrap();
        let mut older =
            UserAccount::new_super_admin("older".into(), "Old".into(), hash.clone(), false);
        older.is_disabled = true;
        older.created_at = 1.0;
        let newer = UserAccount::new_super_admin("newer".into(), "New".into(), hash.clone(), false);
        store.user_store().insert(older).await.unwrap();
        store.user_store().insert(newer.clone()).await.unwrap();
        for enable in [false, true] {
            let result = store
                .cli_reset_password_atomic(None, hash.clone(), false, enable, |_| Ok(()))
                .await
                .unwrap();
            let CliResetTxOutcome::Saved { user, .. } = result else { panic!() };
            assert_eq!(user.id, newer.id);
        }
    }
}
