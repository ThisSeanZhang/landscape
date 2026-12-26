use landscape_macro::LdApiError;

use crate::database::error::DbError;

/// Pure network-interface configuration/validation error.
///
/// Carries no storage or runtime dependency so it can be aggregated into
/// [`ServiceConfigError`](crate::database::ServiceConfigError) without creating
/// a type cycle through [`DbError`].
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum IfaceConfigError {
    #[error("Interface '{0}' not found")]
    #[api_error(id = "iface.not_found", status = 404)]
    NotFound(String),

    #[error(
        "Service '{service_name}' cannot be configured on interface '{iface_name}': zone mismatch"
    )]
    #[api_error(id = "iface.zone_mismatch", status = 422)]
    ZoneMismatch { service_name: crate::domain::iface::zone::ServiceKind, iface_name: String },

    #[error("Bridge '{name}' has external members: {members}")]
    #[api_error(id = "iface.external_bridge_members", status = 409)]
    ExternalBridgeMembers { name: String, members: String },

    #[error("Bridge interface name must not be empty")]
    #[api_error(id = "iface.empty_bridge_name", status = 422)]
    EmptyBridgeName,

    #[error(
        "Invalid bridge name '{name}' (1..={max_len} ASCII letters, digits, '-' or '_'. External bridge names may also contain '.')"
    )]
    #[api_error(id = "iface.invalid_bridge_name", status = 422)]
    InvalidBridgeName { name: String, max_len: usize },

    #[error("Interface '{name}' already exists")]
    #[api_error(id = "iface.bridge_already_exists", status = 409)]
    BridgeAlreadyExists { name: String },

    #[error("Interface '{name}' is not a managed bridge")]
    #[api_error(id = "iface.not_a_bridge", status = 422)]
    NotABridge { name: String },

    #[error("VLAN interface name must not be empty")]
    #[api_error(id = "iface.empty_vlan_name", status = 422)]
    EmptyVlanName,

    #[error(
        "Invalid VLAN interface name '{name}' (1..={max_len} ASCII letters, digits, '.', '-' or '_', without surrounding whitespace)"
    )]
    #[api_error(id = "iface.invalid_vlan_name", status = 422)]
    InvalidVlanName { name: String, max_len: usize },

    #[error("Invalid VLAN ID {vlan_id} (expected 1..=4094)")]
    #[api_error(id = "iface.invalid_vlan_id", status = 422)]
    InvalidVlanId { vlan_id: u16 },

    #[error("Invalid VLAN parent interface '{name}'")]
    #[api_error(id = "iface.invalid_vlan_parent", status = 422)]
    InvalidVlanParent { name: String },

    #[error(
        "Interface '{name}' must be LAN or unassigned and outside any custom bridge to host standalone VLAN interfaces"
    )]
    #[api_error(id = "iface.vlan_parent_zone", status = 409)]
    VlanParentZone { name: String },

    #[error("Interface '{name}' still has VLAN interface '{child}'")]
    #[api_error(id = "iface.has_vlan_children", status = 409)]
    HasVlanChildren { name: String, child: String },

    #[error("VLAN interface '{name}' already exists")]
    #[api_error(id = "iface.vlan_already_exists", status = 409)]
    VlanAlreadyExists { name: String },

    #[error("Interface '{name}' is not a managed VLAN")]
    #[api_error(id = "iface.not_a_vlan", status = 422)]
    NotAVlan { name: String },

    #[error("Interface '{name}' is not a creatable virtual device (bridge or VLAN)")]
    #[api_error(id = "iface.cannot_create_dev", status = 422)]
    CannotCreateDev { name: String },

    #[error(
        "Interface '{name}' still exists in the system and cannot be deleted as an offline config"
    )]
    #[api_error(id = "iface.still_present", status = 409)]
    IfaceStillPresent { name: String },

    #[error(
        "Interface '{name}' cannot be managed; only physical NICs, bridges and VLANs are supported"
    )]
    #[api_error(id = "iface.not_manageable", status = 422)]
    NotManageable { name: String },

    #[error("Interface '{name}' must be explicitly managed first")]
    #[api_error(id = "iface.unmanaged", status = 409)]
    Unmanaged { name: String },

    #[error("Landscape cannot create or delete external device '{name}'")]
    #[api_error(id = "iface.external_device", status = 409)]
    ExternalDevice { name: String },

    #[error("Remove the services and port memberships of '{name}' before releasing it")]
    #[api_error(id = "iface.in_use", status = 409)]
    InUse { name: String },

    #[error("Invalid {field} CPU mask '{value}'")]
    #[api_error(id = "iface.invalid_cpu_balance_mask", status = 422)]
    InvalidCpuBalanceMask { field: &'static str, value: String },
}

/// Kernel / netlink failures while creating a VLAN interface.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum VlanCreateError {
    #[error(
        "Failed to create VLAN '{name}': kernel VLAN support is unavailable (missing 8021q module or CONFIG_VLAN_8021Q): {detail}"
    )]
    #[api_error(id = "iface.vlan.create_vlan_kernel_unsupported", status = 501)]
    KernelUnsupported { name: String, detail: String },

    #[error("Failed to create VLAN '{name}': permission denied: {detail}")]
    #[api_error(id = "iface.vlan.create_vlan_permission_denied", status = 500)]
    PermissionDenied { name: String, detail: String },

    #[error("Failed to create VLAN '{name}': interface already exists")]
    #[api_error(id = "iface.vlan.create_vlan_already_exists", status = 409)]
    AlreadyExists { name: String },

    #[error("Failed to create VLAN '{name}': parent interface not found")]
    #[api_error(id = "iface.vlan.create_vlan_parent_not_found", status = 404)]
    ParentNotFound { name: String },

    #[error("Failed to create VLAN '{name}': parent interface is down")]
    #[api_error(id = "iface.vlan.create_vlan_parent_down", status = 409)]
    ParentDown { name: String },

    #[error("Failed to create VLAN '{name}': {detail}")]
    #[api_error(id = "iface.vlan.create_vlan_failed", status = 500)]
    Failed { name: String, detail: String },
}

/// Runtime kernel / netlink / `iw` / `sysfs` interface operation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum IfaceServiceError {
    #[error("Failed to create bridge '{name}'")]
    #[api_error(id = "iface.create_bridge_failed", status = 500)]
    CreateBridgeFailed { name: String },

    #[error("Failed to delete bridge '{name}'")]
    #[api_error(id = "iface.delete_bridge_failed", status = 500)]
    DeleteBridgeFailed { name: String },

    #[error(transparent)]
    #[api_error(transparent)]
    VlanCreate(#[from] VlanCreateError),

    #[error("Failed to delete VLAN '{name}'")]
    #[api_error(id = "iface.delete_vlan_failed", status = 500)]
    DeleteVlanFailed { name: String },

    #[error("Failed to update bridge controller for interface '{iface_name}'")]
    #[api_error(id = "iface.set_controller_failed", status = 500)]
    SetControllerFailed { iface_name: String },

    #[error("Failed to change link state for interface '{iface_name}'")]
    #[api_error(id = "iface.change_status_failed", status = 500)]
    ChangeDevStatusFailed { iface_name: String },

    #[error("Failed to switch Wi-Fi mode for interface '{iface_name}'")]
    #[api_error(id = "iface.change_wifi_mode_failed", status = 500)]
    ChangeWifiModeFailed { iface_name: String },

    #[error("Failed to apply CPU soft balance for interface '{iface_name}'")]
    #[api_error(id = "iface.set_cpu_balance_failed", status = 500)]
    SetCpuBalanceFailed { iface_name: String },
}

/// Application-layer network-interface error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum IfaceError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] IfaceConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] IfaceServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
