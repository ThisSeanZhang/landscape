//! Container network configuration types.
//!
//! Three attachment modes are supported. All addresses are explicit; Landscape
//! never allocates IPs.
//! - `none`   : isolated network namespace (loopback only)
//! - `veth`   : routed point-to-point veth straight to the host
//! - `bridge` : veth attached to a managed bridge

use serde::{Deserialize, Serialize};

/// How a container is attached to the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerNetworkMode {
    #[default]
    None,
    Veth,
    Bridge,
}

impl ContainerNetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerNetworkMode::None => "none",
            ContainerNetworkMode::Veth => "veth",
            ContainerNetworkMode::Bridge => "bridge",
        }
    }
}

/// Required interface-name prefix for Landscape-managed container bridges.
///
/// Enforcing this prefix guarantees container networks can never collide with
/// or accidentally delete host/LAN bridges such as `br_lan` or `docker0`.
pub const CONTAINER_BRIDGE_PREFIX: &str = "br-ld";
/// Maximum suffix length after [`CONTAINER_BRIDGE_PREFIX`] so the full name
/// stays within Linux `IFNAMSIZ - 1` (15 bytes).
pub const CONTAINER_BRIDGE_MAX_SUFFIX_LEN: usize = 15 - CONTAINER_BRIDGE_PREFIX.len();

/// Definition of a managed container bridge network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerNetworkConfig {
    pub name: String,
    /// Bridge interface name, e.g. `br-ld0`.
    pub bridge_name: String,
    /// Gateway IPv4 address (dotted quad).
    pub gateway: String,
    /// Subnet prefix length.
    pub prefix: u8,
}
