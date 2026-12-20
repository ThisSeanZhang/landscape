use serde::{Deserialize, Serialize};

use super::wifi::LandscapeWifiInterface;
use crate::domain::iface::SysIface;
use crate::domain::iface::{IfaceZoneType, NetworkIfaceConfig};

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ManageIface {
    pub zone: IfaceZoneType,
    pub lifecycle: super::IfaceLifecycle,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VlanCreate {
    /// Optional custom interface name. Defaults to `{parent_iface_name}.{vlan_id}` when omitted or empty.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = true))]
    pub name: Option<String>,
    pub parent_iface_name: String,
    pub vlan_id: u16,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AddController {
    pub link_name: String,
    /// Use zero only to clear a stored controller while the interface is offline.
    pub link_ifindex: u32,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub master_name: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub master_ifindex: Option<u32>,
    /// Forget only this saved bridge name. Never change the live attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub clear_saved_controller: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChangeZone {
    pub iface_name: String,
    pub zone: IfaceZoneType,
}

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ManagedIface {
    pub config: NetworkIfaceConfig,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub status: Option<SysIface>,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub wifi_info: Option<LandscapeWifiInterface>,
}

#[derive(Serialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UnmanagedIface {
    pub status: SysIface,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub wifi_info: Option<LandscapeWifiInterface>,
}

#[derive(Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct IfacesInfo {
    pub managed: Vec<ManagedIface>,
    pub unmanaged: Vec<UnmanagedIface>,
}
