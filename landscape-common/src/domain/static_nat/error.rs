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
