use super::config::{DnsCacheConfig, DohConfig};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GetDnsCacheConfigResponse {
    pub cache: DnsCacheConfig,
    pub hash: String,
}

#[derive(Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateDnsCacheConfigRequest {
    pub new_cache: DnsCacheConfig,
    pub expected_hash: String,
}

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GetDohConfigResponse {
    pub doh: DohConfig,
    pub hash: String,
}

#[derive(Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateDohConfigRequest {
    pub new_doh: DohConfig,
    pub expected_hash: String,
}
