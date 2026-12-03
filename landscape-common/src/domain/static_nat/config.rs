use serde::{Deserialize, Serialize};

pub use super::api::PortConflictCheckResponse;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StaticMapPair {
    pub wan_port: u16,
    pub lan_port: u16,
}
