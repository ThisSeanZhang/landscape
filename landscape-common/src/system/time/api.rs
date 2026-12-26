use serde::{Deserialize, Serialize};

use super::config::TimeConfig;

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GetTimeConfigResponse {
    pub time: TimeConfig,
    pub hash: String,
}

#[derive(Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateTimeConfigRequest {
    pub new_time: TimeConfig,
    pub expected_hash: String,
}
