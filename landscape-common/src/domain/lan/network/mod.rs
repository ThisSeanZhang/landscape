pub mod config;
pub mod error;

pub use config::*;

/// The last stage reached when an interface has no native LAN ingress hook.
#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum LanXdpFallback {
    RouteInactive,
    NotRequested,
    VlanDevice,
    LoadFailed,
    VlanOffload,
    AttachFailed,
    HandoffFailed,
    Detached,
}

#[derive(Debug, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanIfaceStatus {
    pub iface_name: String,
    pub ifindex: u32,
    pub up: bool,
    /// VIDs selected by the route program on this shared interface.
    pub routed_vids: Vec<u16>,
    pub tc: bool,
    pub xdp: bool,
    pub xdp_fallback: Option<LanXdpFallback>,
}
