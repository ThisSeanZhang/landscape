pub mod api;
pub mod config;
pub mod error;
pub mod password;
pub mod runtime;
pub mod user;

use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LoginInfo {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LoginResult {
    pub success: bool,
    pub token: String,
    pub nickname: String,
    /// The session can only inspect its identity and change its password.
    pub must_change_password: bool,
}

pub use api::{
    AuthMode, AuthResetTarget, AuthSessionInfo, AuthStatusResponse, ChangePasswordRequest,
    InitAdminRequest, ResetLocalPasswordRequest,
};
pub use config::LandscapeAuthConfig;
pub use error::{AuthError, PasswordChangeError, SystemSettingError, UserConfigError};
pub use runtime::AuthRuntimeConfig;
pub use user::{
    AUTH_BOOTSTRAP_SETTING_KEY, AuthBootstrapSource, AuthBootstrapState, AuthSigningKey,
    JWT_SIGNING_KEY_PURPOSE, SystemSetting, UserAccount,
};
