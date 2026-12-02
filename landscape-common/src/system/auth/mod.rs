pub mod api;
pub mod config;
pub mod error;
pub mod runtime;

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
}

pub use api::ChangePasswordRequest;
pub use config::LandscapeAuthConfig;
pub use error::{AuthError, PasswordChangeError};
pub use runtime::AuthRuntimeConfig;
