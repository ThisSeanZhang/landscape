use serde::{Deserialize, Serialize};

use super::config::GatewayConfig;

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GetGatewayConfigResponse {
    pub gateway: GatewayConfig,
    pub hash: String,
}

#[derive(Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpdateGatewayConfigRequest {
    pub new_gateway: GatewayConfig,
    pub expected_hash: String,
}
