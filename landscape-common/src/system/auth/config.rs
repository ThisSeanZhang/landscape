use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeAuthConfig {
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub admin_user: Option<String>,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub admin_pass: Option<String>,
    /// Allow creating the initial administrator account via WebUI when the
    /// database has no users yet. Defaults to `false`.
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub allow_web_init: Option<bool>,
}
