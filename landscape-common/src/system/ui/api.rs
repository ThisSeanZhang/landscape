use serde::{Deserialize, Serialize};

use super::config::UiConfig;

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GetUiConfigResponse {
    pub ui: UiConfig,
    pub hash: String,
}

#[derive(Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateUiConfigRequest {
    pub new_ui: UiConfig,
    pub expected_hash: String,
}
