use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ValidateIpPayload {
    pub lan_network_id: uuid::Uuid,
    pub ipv4: String,
}
