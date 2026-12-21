use std::net::{Ipv4Addr, Ipv6Addr};

use landscape_macro::LdApiError;

use crate::database::ConfigId;
use crate::database::error::DbError;
use crate::net::MacAddr;

/// Pure enrolled-device configuration/validation error.
///
/// Carries no storage dependency so it can be aggregated into
/// [`ServiceConfigError`](crate::database::ServiceConfigError) without creating
/// a type cycle through [`DbError`].
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum EnrolledDeviceConfigError {
    #[error("Enrolled device '{0}' not found")]
    #[api_error(id = "enrolled_device.not_found", status = 404)]
    NotFound(ConfigId),

    #[error("Device icon must be a Base64-encoded static PNG up to 128 × 128 pixels and 64 KiB")]
    #[api_error(id = "enrolled_device.invalid_icon", status = 422)]
    InvalidIcon,

    #[error("Create tags first and supply their IDs in tag_ids")]
    #[api_error(id = "enrolled_device.tag_ids_required", status = 422)]
    TagIdsRequired,

    #[error("Tag name cannot be empty")]
    #[api_error(id = "enrolled_device.empty_tag_name", status = 422)]
    EmptyTagName,

    #[error("Tag name '{name}' already exists")]
    #[api_error(id = "enrolled_device.tag_name_conflict", status = 409)]
    TagNameConflict { name: String },

    #[error("Tag color must be a six-digit hex color")]
    #[api_error(id = "enrolled_device.invalid_tag_color", status = 422)]
    InvalidTagColor,

    #[error("Device tag '{0}' not found")]
    #[api_error(id = "enrolled_device.tag_not_found", status = 404)]
    TagNotFound(ConfigId),

    #[error("Hostname cannot be empty")]
    #[api_error(id = "enrolled_device.empty_hostname", status = 422)]
    EmptyHostname,

    #[error("Invalid hostname '{hostname}'")]
    #[api_error(id = "enrolled_device.invalid_hostname", status = 422)]
    InvalidHostname { hostname: String },

    #[error("Hostname '{hostname}' exceeds DNS length limits")]
    #[api_error(id = "enrolled_device.hostname_too_long", status = 422)]
    HostnameTooLong { hostname: String },

    #[error("Hostname '{hostname}' is already used by another device")]
    #[api_error(id = "enrolled_device.hostname_conflict", status = 409)]
    HostnameConflict { hostname: String },

    #[error("MAC address {mac} already has an existing binding")]
    #[api_error(id = "enrolled_device.mac_conflict", status = 409)]
    MacConflict { mac: MacAddr },

    #[error("Invalid IPv4 address '{ipv4}'")]
    #[api_error(id = "enrolled_device.invalid_ipv4", status = 400)]
    InvalidIpv4 { ipv4: String },

    #[error("IPv4 address {ipv4} is reserved and cannot be used for static binding")]
    #[api_error(id = "enrolled_device.reserved_ipv4", status = 422)]
    ReservedIpv4 { ipv4: Ipv4Addr },

    #[error("IPv4 address {ipv4} is not within the DHCP range of LAN network '{lan_network_id}'")]
    #[api_error(id = "enrolled_device.ipv4_out_of_range", status = 422)]
    Ipv4OutOfDhcpRange { ipv4: Ipv4Addr, lan_network_id: ConfigId },

    #[error("IPv4 address {ipv4} is already assigned to MAC {existing_mac}")]
    #[api_error(id = "enrolled_device.ipv4_conflict", status = 409)]
    Ipv4Conflict { ipv4: Ipv4Addr, existing_mac: MacAddr },

    #[error("IPv6 address :: is reserved and cannot be used for static binding")]
    #[api_error(id = "enrolled_device.reserved_ipv6", status = 422)]
    ReservedIpv6,

    #[error("Static IPv6 '{ipv6}' must be a /64 host suffix (e.g. ::100) — prefix must be omitted")]
    #[api_error(id = "enrolled_device.ipv6_not_host_suffix", status = 422)]
    Ipv6NotHostSuffix { ipv6: Ipv6Addr },

    #[error(
        "Static IPv6 host suffix '{ipv6}' must keep IID bit 63 clear (e.g. ::7fff:ffff:ffff:ffff)"
    )]
    #[api_error(id = "enrolled_device.ipv6_invalid_lan_iid", status = 422)]
    Ipv6InvalidLanIid { ipv6: Ipv6Addr },

    #[error("IPv6 address {ipv6} is already assigned to MAC {existing_mac}")]
    #[api_error(id = "enrolled_device.ipv6_conflict", status = 409)]
    Ipv6Conflict { ipv6: Ipv6Addr, existing_mac: MacAddr },
}

/// Application-layer enrolled-device error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum EnrolledDeviceError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] EnrolledDeviceConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
