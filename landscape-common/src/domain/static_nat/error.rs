use landscape_macro::LdApiError;
use uuid::Uuid;

use crate::database::ConfigId;

/// Pure static NAT configuration error.
///
/// This type deliberately carries no storage dependency so it can be aggregated
/// into the shared config error without creating a type cycle through `DbError`.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum StaticNatConfigError {
    #[error("Static NAT mapping '{0}' not found")]
    #[api_error(id = "static_nat.not_found", status = 404)]
    NotFound(ConfigId),

    #[error("Device '{0}' referenced in static NAT config does not exist")]
    #[api_error(id = "static_nat.device_not_found", status = 404)]
    DeviceNotFound(ConfigId),

    #[error("Device '{0}' does not have an IPv4 address")]
    #[api_error(id = "static_nat.device_missing_ipv4", status = 422)]
    DeviceMissingIpv4(ConfigId),

    #[error("Device '{0}' does not have an IPv6 address")]
    #[api_error(id = "static_nat.device_missing_ipv6", status = 422)]
    DeviceMissingIpv6(ConfigId),

    #[error("Static NAT target must resolve to a valid target: {0}")]
    #[api_error(id = "static_nat.invalid_target", status = 422)]
    InvalidTarget(String),

    #[error("Static NAT port mappings must not be empty when enabled")]
    #[api_error(id = "static_nat.empty_port_mappings", status = 422)]
    EmptyPortMappings,

    #[error("Enabled static NAT mapping must define a LAN target")]
    #[api_error(id = "static_nat.missing_lan_target", status = 422)]
    MissingLanTarget,

    #[error("Device target must select at least one valid enrolled device")]
    #[api_error(id = "static_nat.empty_device_target", status = 422)]
    EmptyDeviceTarget,

    #[error("Device target must select a valid enrolled device")]
    #[api_error(id = "static_nat.invalid_device_target", status = 422)]
    InvalidDeviceTarget,

    #[error("Device target must not contain duplicate devices")]
    #[api_error(id = "static_nat.duplicate_device_target", status = 422)]
    DuplicateDeviceTarget,

    #[error("{field}[{index}] must not be 0")]
    #[api_error(id = "static_nat.zero_port", status = 422)]
    ZeroPort { field: &'static str, index: usize },

    #[error("Port {port} at index {index} is duplicated")]
    #[api_error(id = "static_nat.duplicate_port", status = 422)]
    DuplicatePort { port: u16, index: usize },

    #[error("Protocol {protocol} at index {index} must be 6 (TCP) or 17 (UDP)")]
    #[api_error(id = "static_nat.invalid_protocol", status = 422)]
    InvalidProtocol { protocol: u8, index: usize },

    #[error("Enabled IPv4 static NAT mapping requires an IPv4-capable target")]
    #[api_error(id = "static_nat.target_missing_ipv4_address", status = 422)]
    TargetMissingIpv4Address,

    #[error("Enabled IPv6 static NAT mapping requires an IPv6-capable target")]
    #[api_error(id = "static_nat.target_missing_ipv6_address", status = 422)]
    TargetMissingIpv6Address,

    #[error("Local target does not support opening all ports")]
    #[api_error(id = "static_nat.local_target_all_ports_unsupported", status = 422)]
    LocalTargetAllPortsUnsupported,

    #[error(
        "Static NAT port {port} conflicts with dynamic range on '{iface_name}' ({protocol} range {start}-{end})"
    )]
    #[api_error(id = "static_nat.port_conflict", status = 409)]
    PortConflict { port: u16, iface_name: String, protocol: u8, start: u16, end: u16 },

    #[error(
        "Static NAT mapping {mapping_id} port {port} overlaps with dynamic {protocol} range {start}-{end}"
    )]
    #[api_error(id = "static_nat.port_in_dynamic_range", status = 409)]
    PortInDynamicRange { mapping_id: Uuid, port: u16, protocol: u8, start: u16, end: u16 },

    #[error(
        "Static NAT port {port} (protocol {protocol}) is already used by enabled mapping {other_id}"
    )]
    #[api_error(id = "static_nat.static_port_conflict", status = 409)]
    StaticPortConflict { port: u16, protocol: u8, other_id: Uuid },
}

/// Application-layer static NAT error: aggregates pure config errors with the
/// storage failures that surround them.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum StaticNatError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] StaticNatConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] crate::database::error::DbError),
}
