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

    #[error("Bridge interface name must not be empty")]
    #[api_error(id = "iface.empty_bridge_name", status = 422)]
    EmptyBridgeName,

    #[error(
        "Invalid bridge interface name '{name}' (1..={max_len} ASCII letters, digits, '-' or '_', without surrounding whitespace)"
    )]
    #[api_error(id = "iface.invalid_bridge_name", status = 422)]
    InvalidBridgeName { name: String, max_len: usize },

    #[error("Interface '{name}' already exists")]
    #[api_error(id = "iface.bridge_already_exists", status = 409)]
    BridgeAlreadyExists { name: String },

    #[error("Interface '{name}' is not a managed bridge")]
    #[api_error(id = "iface.not_a_bridge", status = 422)]
    NotABridge { name: String },

    #[error("Invalid {field} CPU mask '{value}'")]
    #[api_error(id = "iface.invalid_cpu_balance_mask", status = 422)]
    InvalidCpuBalanceMask { field: &'static str, value: String },

    #[error("{field} cannot be empty")]
    #[api_error(id = "iface.empty_name", status = 422)]
    EmptyIfaceName { field: &'static str },

    #[error("{field} '{name}' exceeds maximum length of {max_len} bytes")]
    #[api_error(id = "iface.name_too_long", status = 422)]
    IfaceNameTooLong { field: &'static str, name: String, max_len: usize },

    #[error("{field} '{name}' is not a valid Linux interface name")]
    #[api_error(id = "iface.invalid_name", status = 422)]
    InvalidIfaceName { field: &'static str, name: String },

    #[error("Interface '{name}' cannot attach to itself")]
    #[api_error(id = "iface.self_controller", status = 422)]
    SelfController { name: String },

    #[error("Duplicate interface config '{name}'")]
    #[api_error(id = "iface.duplicate_config", status = 422)]
    DuplicateIfaceConfig { name: String },

    #[error("VLAN ID must be between {min} and {max}, got {vlan_id}")]
    #[api_error(id = "iface.invalid_vlan_id", status = 422)]
    InvalidVlanId { vlan_id: u16, min: u16, max: u16 },

    #[error("VLAN interface '{name}' cannot use itself as parent_dev_name")]
    #[api_error(id = "iface.vlan_self_parent", status = 422)]
    VlanSelfParent { name: String },

    #[error("Interface '{name}' already exists")]
    #[api_error(id = "iface.vlan_already_exists", status = 409)]
    VlanAlreadyExists { name: String },

    #[error("VLAN ID {vlan_id} on parent '{parent_dev_name}' already exists as '{existing_name}'")]
    #[api_error(id = "iface.duplicate_vlan_tuple", status = 409)]
    DuplicateVlanTuple { vlan_id: u16, parent_dev_name: String, existing_name: String },

    #[error("VLAN parent chain for '{name}' contains a cycle")]
    #[api_error(id = "iface.vlan_parent_cycle", status = 422)]
    VlanParentCycle { name: String },

    #[error("Loopback interface cannot be used as VLAN parent")]
    #[api_error(id = "iface.vlan_loopback_parent", status = 422)]
    VlanLoopbackParent,

    #[error("Interface '{name}' is not a managed VLAN device")]
    #[api_error(id = "iface.not_a_vlan", status = 422)]
    NotAVlan { name: String },

    #[error("Kernel interface '{name}' is not a VLAN device ({dev_kind})")]
    #[api_error(id = "iface.kernel_not_a_vlan", status = 422)]
    KernelNotAVlan { name: String, dev_kind: String },

    #[error("Interface '{name}' cannot be deleted while child VLAN '{child_name}' depends on it")]
    #[api_error(id = "iface.has_child_vlans", status = 409)]
    HasChildVlans { name: String, child_name: String },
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

    #[error("Failed to create VLAN interface '{name}'")]
    #[api_error(id = "iface.create_vlan_failed", status = 500)]
    CreateVlanFailed { name: String },

    #[error("Failed to delete VLAN interface '{name}'")]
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
