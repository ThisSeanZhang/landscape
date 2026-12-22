use std::net::Ipv4Addr;

use landscape_macro::LdApiError;

use crate::database::error::DbError;

/// Pure DHCPv4 configuration/validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DhcpConfigError {
    #[error("DHCPv4 service config for '{id}' not found")]
    #[api_error(id = "dhcp.config_not_found", status = 404)]
    ConfigNotFound { id: String },

    #[error(
        "DHCP IP range conflict with LAN network '{conflict_network_id}': {range_start} - {range_end}"
    )]
    #[api_error(id = "dhcp.ip_conflict", status = 409)]
    IpConflict { conflict_network_id: uuid::Uuid, range_start: Ipv4Addr, range_end: Ipv4Addr },

    #[error("network_mask ({mask}) must be between 1 and 30")]
    #[api_error(id = "dhcp.invalid_network_mask", status = 422)]
    InvalidNetworkMask { mask: u8 },

    #[error("server_ip_addr ({ip}) is not a usable host in the /{mask} subnet")]
    #[api_error(id = "dhcp.invalid_server_ip", status = 422)]
    InvalidServerIp { ip: Ipv4Addr, mask: u8 },

    #[error("ip_range_start ({ip}) is not in the /{mask} subnet")]
    #[api_error(id = "dhcp.range_start_out_of_subnet", status = 422)]
    RangeStartOutOfSubnet { ip: Ipv4Addr, mask: u8 },

    #[error("ip_range_start ({ip}) must not equal server_ip_addr")]
    #[api_error(id = "dhcp.range_start_equals_server_ip", status = 422)]
    RangeStartEqualsServerIp { ip: Ipv4Addr },

    #[error("DHCP address pool must exclude server_ip_addr ({ip})")]
    #[api_error(id = "dhcp.range_includes_server_ip", status = 422)]
    RangeIncludesServerIp { ip: Ipv4Addr },

    #[error("ip_range_end ({ip}) is not in the /{mask} subnet")]
    #[api_error(id = "dhcp.range_end_out_of_subnet", status = 422)]
    RangeEndOutOfSubnet { ip: Ipv4Addr, mask: u8 },

    #[error("ip_range_end ({end}) must be >= ip_range_start ({start})")]
    #[api_error(id = "dhcp.invalid_range_order", status = 422)]
    InvalidRangeOrder { start: Ipv4Addr, end: Ipv4Addr },

    #[error("address_lease_time must be > 0")]
    #[api_error(id = "dhcp.zero_lease_time", status = 422)]
    ZeroLeaseTime,

    #[error("{option} must not be empty")]
    #[api_error(id = "dhcp.empty_option_value", status = 422)]
    EmptyOptionValue { option: &'static str },

    #[error("{option} must contain only ASCII characters")]
    #[api_error(id = "dhcp.non_ascii_option_value", status = 422)]
    NonAsciiOptionValue { option: &'static str },

    #[error("{option} too long ({len} bytes, max {max})")]
    #[api_error(id = "dhcp.option_value_too_long", status = 422)]
    OptionValueTooLong { option: &'static str, len: usize, max: usize },

    #[error("VendorExtensions must be an even-length hexadecimal string")]
    #[api_error(id = "dhcp.invalid_vendor_hex", status = 422)]
    InvalidVendorHex,

    #[error("RelayAgentInformation payload is empty or exceeds 255 bytes")]
    #[api_error(id = "dhcp.invalid_relay_agent_info", status = 422)]
    InvalidRelayAgentInfo,

    #[error("Option 42 requires 1 to 63 unicast IPv4 addresses")]
    #[api_error(id = "dhcp.invalid_ntp_servers", status = 422)]
    InvalidNtpServers,

    #[error("Invalid DNR domain '{domain}'")]
    #[api_error(id = "dhcp.invalid_dnr_domain", status = 422)]
    InvalidDnrDomain { domain: String },

    #[error("Invalid DNR IPv4 address '{ip}'")]
    #[api_error(id = "dhcp.invalid_dnr_ipv4", status = 422)]
    InvalidDnrIpv4 { ip: Ipv4Addr },

    #[error("DNR port must be between 1 and 65535")]
    #[api_error(id = "dhcp.invalid_dnr_port", status = 422)]
    InvalidDnrPort,

    #[error("DNR doh_path must be an ASCII path starting with '/'")]
    #[api_error(id = "dhcp.invalid_dnr_doh_path", status = 422)]
    InvalidDnrDohPath,

    #[error("Duplicate custom DHCP option code {code}")]
    #[api_error(id = "dhcp.duplicate_custom_option", status = 422)]
    DuplicateCustomOption { code: u8 },

    #[error("DHCP option code {code} ({name}) is protocol-reserved and cannot be filtered")]
    #[api_error(id = "dhcp.protocol_reserved_filter_option", status = 422)]
    ProtocolReservedFilterOption { code: u8, name: &'static str },

    #[error("DHCP option code {code} ({name}) is server-managed and cannot be filtered")]
    #[api_error(id = "dhcp.server_managed_filter_option", status = 422)]
    ServerManagedFilterOption { code: u8, name: &'static str },

    #[error("Duplicate filter DHCP option code {code}")]
    #[api_error(id = "dhcp.duplicate_filter_option", status = 422)]
    DuplicateFilterOption { code: u8 },
}

/// Application-layer DHCPv4 error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DhcpError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] DhcpConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
