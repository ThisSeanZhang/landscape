use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DEFAULT_ADMIN_NICKNAME;
use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::utils::time::{get_f64_timestamp, now_ms};

use super::error::UserConfigError;
use super::password::{is_valid_password_hash, validate_username};

/// Key in `system_settings` tracking one-time auth bootstrap state.
pub const AUTH_BOOTSTRAP_SETTING_KEY: &str = "auth.bootstrap";

/// Signing key purpose used for web/API JWT signatures.
pub const JWT_SIGNING_KEY_PURPOSE: &str = "jwt";

fn default_user_id() -> Uuid {
    Uuid::new_v4()
}

fn default_nickname() -> String {
    DEFAULT_ADMIN_NICKNAME.to_string()
}

const fn default_token_version() -> i64 {
    1
}

/// Persisted user account (`users` table).
///
/// Exported in `InitConfig` with Argon2id `password_hash` (never plaintext) so
/// migrating to a new device preserves login credentials cleanly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserAccount {
    #[serde(default = "default_user_id")]
    pub id: Uuid,
    pub username: String,
    #[serde(default = "default_nickname")]
    pub nickname: String,
    pub password_hash: String,
    #[serde(default)]
    pub is_super_admin: bool,
    #[serde(default)]
    pub is_disabled: bool,
    /// Local password logins are restricted until the administrator changes this password.
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default = "default_token_version")]
    pub token_version: i64,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "get_f64_timestamp")]
    pub created_at: f64,
    #[serde(default = "get_f64_timestamp")]
    pub update_at: f64,
}

impl UserAccount {
    pub fn new_super_admin(
        username: String,
        nickname: String,
        password_hash: String,
        must_change_password: bool,
    ) -> Self {
        let now = get_f64_timestamp();
        Self {
            id: Uuid::new_v4(),
            username,
            nickname,
            password_hash,
            is_super_admin: true,
            is_disabled: false,
            must_change_password,
            token_version: 1,
            remark: String::new(),
            created_at: now,
            update_at: now,
        }
    }

    /// Display name shown in WebUI responses; falls back to `DEFAULT_ADMIN_NICKNAME`
    /// so the real login username is never exposed in UI screenshots.
    pub fn display_nickname(&self) -> &str {
        let trimmed = self.nickname.trim();
        if trimmed.is_empty() { DEFAULT_ADMIN_NICKNAME } else { trimmed }
    }
}

impl LandscapeDBStore<Uuid> for UserAccount {
    fn get_id(&self) -> Uuid {
        self.id
    }

    fn get_update_at(&self) -> f64 {
        self.update_at
    }

    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl ValidatableConfig for UserAccount {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if validate_username(&self.username).is_err() {
            return Err(UserConfigError::InvalidUsername(self.username.clone()).into());
        }
        if self.nickname.chars().count() > 64 || self.nickname.chars().any(char::is_control) {
            return Err(UserConfigError::InvalidNickname.into());
        }
        if !is_valid_password_hash(&self.password_hash) {
            return Err(UserConfigError::InvalidPasswordHash.into());
        }
        if self.token_version < 1 || self.token_version >= i64::MAX - 1 {
            return Err(UserConfigError::InvalidTokenVersion.into());
        }
        Ok(())
    }
}

/// Generic persisted system setting row (`system_settings` table).
///
/// Exported in `InitConfig` so standalone DB-backed settings survive device migration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemSetting {
    pub key: String,
    pub value: serde_json::Value,
    #[serde(default = "default_setting_version")]
    pub version: i32,
    #[serde(default = "default_now_ms")]
    pub updated_at: i64,
}

const fn default_setting_version() -> i32 {
    1
}

fn default_now_ms() -> i64 {
    now_ms() as i64
}

/// Origin of the initial database auth bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthBootstrapSource {
    LegacyDefault,
    Toml,
    Generated,
    WebInit,
    Import,
    Cli,
    StartupOverride,
}

/// Standalone struct stored under `system_settings["auth.bootstrap"]`.
/// Intentionally decoupled from `LandscapeConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthBootstrapState {
    pub toml_migrated: bool,
    pub source: AuthBootstrapSource,
    pub migrated_at: i64,
}

impl AuthBootstrapState {
    pub fn new(source: AuthBootstrapSource) -> Self {
        Self {
            toml_migrated: true,
            source,
            migrated_at: now_ms() as i64,
        }
    }
}

/// Machine-local signing key stored in `auth_signing_keys`.
///
/// Intentionally NOT exported in `InitConfig`: migrating to a new device generates
/// a fresh signing key so prior browser sessions are cleanly invalidated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSigningKey {
    pub id: Uuid,
    pub purpose: String,
    pub secret: String,
    pub is_active: bool,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl AuthSigningKey {
    pub fn new_active(purpose: impl Into<String>, secret: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            purpose: purpose.into(),
            secret,
            is_active: true,
            created_at: now_ms() as i64,
            revoked_at: None,
        }
    }
}
