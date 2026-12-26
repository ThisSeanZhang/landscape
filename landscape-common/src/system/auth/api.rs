use serde::{Deserialize, Serialize};

use super::error::{AuthError, PasswordChangeError};
use super::password::{normalize_nickname, validate_password_complexity, validate_username};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum AuthMode {
    Local,
    Temporary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthResetTarget {
    pub id: uuid::Uuid,
    pub username: String,
}

/// Only returned to an authenticated administrator. A temporary login name
/// may differ from every local account.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthSessionInfo {
    pub mode: AuthMode,
    pub username: String,
    pub must_change_password: bool,
    pub targets: Vec<AuthResetTarget>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ResetLocalPasswordRequest {
    /// The local administrator selected for recovery.
    pub user_id: uuid::Uuid,
    /// The temporary password used to sign in for this run.
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
}

impl ChangePasswordRequest {
    pub fn validate_new_password(&self) -> Result<(), PasswordChangeError> {
        if self.current_password.is_empty() {
            return Err(PasswordChangeError::CurrentPasswordIncorrect);
        }
        if self.new_password != self.confirm_password {
            return Err(PasswordChangeError::PasswordMismatch);
        }
        validate_password_complexity(&self.new_password)?;
        if self.new_password == self.current_password {
            return Err(PasswordChangeError::SamePassword);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthStatusResponse {
    pub need_init: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InitAdminRequest {
    pub username: String,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub nickname: Option<String>,
    pub password: String,
    pub confirm_password: String,
}

impl InitAdminRequest {
    pub fn validate_and_normalize(&self) -> Result<(String, String), AuthError> {
        let username = self.username.trim();
        validate_username(username)?;
        let nickname = normalize_nickname(self.nickname.as_deref())?;
        if self.password != self.confirm_password {
            return Err(PasswordChangeError::PasswordMismatch.into());
        }
        validate_password_complexity(&self.password)?;
        Ok((username.to_string(), nickname))
    }
}
