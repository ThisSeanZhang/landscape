use landscape_macro::LdApiError;

use crate::database::ConfigId;
use crate::database::error::DbError;

/// Pure WAN link configuration/validation error.
///
/// Carries no storage or runtime dependency so it can be aggregated into
/// [`ServiceConfigError`](crate::database::ServiceConfigError) without creating
/// a type cycle through [`DbError`].
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum WanLinkConfigError {
    #[error("Invalid Portal configuration: {reason}")]
    #[api_error(id = "wan_link.invalid_portal", status = 422)]
    InvalidPortal { reason: &'static str },

    #[error("Portal profile '{id}' not found")]
    #[api_error(id = "wan_link.portal_profile_not_found", status = 404)]
    PortalProfileNotFound { id: ConfigId },

    #[error("Portal profile '{name}' already exists")]
    #[api_error(id = "wan_link.portal_profile_conflict", status = 409)]
    PortalProfileConflict { name: String },

    #[error("Portal profile changed. Review the latest request destinations before saving.")]
    #[api_error(id = "wan_link.portal.profile_version_conflict", status = 409)]
    PortalProfileVersionConflict,

    #[error("The WAN links using this Portal profile changed. Review them before saving.")]
    #[api_error(id = "wan_link.portal.bindings_changed", status = 409)]
    PortalProfileBindingsChanged,

    #[error("Portal profile is still in use by {links}")]
    #[api_error(id = "wan_link.portal_profile_in_use", status = 409)]
    PortalProfileInUse { links: String },

    #[error("WAN link '{0}' not found")]
    #[api_error(id = "wan_link.not_found", status = 404)]
    NotFound(ConfigId),

    #[error("Referenced WAN link '{link_id}' does not exist")]
    #[api_error(id = "wan_link.unknown_reference", status = 422)]
    UnknownReference { link_id: ConfigId },

    #[error("WAN link '{link}' is still in use by {references}")]
    #[api_error(id = "wan_link.in_use", status = 409)]
    InUse { link: String, references: String },

    #[error("Attach interface name must not be empty")]
    #[api_error(id = "wan_link.empty_attach_iface", status = 422)]
    EmptyAttachIface,

    #[error("Invalid or reserved WAN interface name '{iface_name}'")]
    #[api_error(id = "wan_link.invalid_attach_iface", status = 422)]
    InvalidAttachIface { iface_name: String },

    #[error("Static WAN IPv4 address {ip} must differ from its gateway")]
    #[api_error(id = "wan_link.gateway_equals_address", status = 422)]
    GatewayEqualsAddress { ip: std::net::Ipv4Addr },

    #[error("Static WAN IPv4 address {ip} is also assigned to a LAN")]
    #[api_error(id = "wan_link.lan_address_conflict", status = 409)]
    LanAddressConflict { ip: std::net::Ipv4Addr },

    #[error("link_chain_id ({chain_id}) must be 0 (unassigned) or between {min} and {max}")]
    #[api_error(id = "wan_link.invalid_chain_id", status = 422)]
    InvalidChainId { chain_id: u16, min: u16, max: u16 },

    #[error("PPPoE interface name must not be empty")]
    #[api_error(id = "wan_link.empty_ppp_iface", status = 422)]
    EmptyPppIface,

    #[error(
        "Invalid or reserved PPPoE interface name '{iface_name}' (1..={max_len} ASCII letters, digits, '-' or '_', without surrounding whitespace)"
    )]
    #[api_error(id = "wan_link.invalid_ppp_iface", status = 422)]
    InvalidPppIface { iface_name: String, max_len: usize },

    #[error("PPPoE interface name '{iface_name}' cannot be the same as its attached interface")]
    #[api_error(id = "wan_link.ppp_same_as_attach", status = 422)]
    PppSameAsAttachIface { iface_name: String },

    #[error("PPPoE '{field}' must not be empty")]
    #[api_error(id = "wan_link.empty_ppp_field", status = 422)]
    EmptyPppField { field: &'static str },

    #[error("PPPoE '{field}' exceeds {max_len} characters")]
    #[api_error(id = "wan_link.ppp_field_too_long", status = 422)]
    PppFieldTooLong { field: &'static str, max_len: usize },

    #[error("PPPoE '{field}' contains forbidden characters")]
    #[api_error(id = "wan_link.ppp_field_forbidden_chars", status = 422)]
    PppFieldForbiddenChars { field: &'static str },

    #[error("expected_pd_len ({len}) must be between 56 and 64")]
    #[api_error(id = "wan_link.invalid_expected_pd_len", status = 422)]
    InvalidExpectedPdLen { len: u8 },

    #[error("clamp_size ({clamp_size}) must be between 536 and 1500")]
    #[api_error(id = "wan_link.invalid_mss_clamp_size", status = 422)]
    InvalidMssClampSize { clamp_size: u16 },

    #[error("Health check enabled but nothing to probe: set targets or probe_gateway")]
    #[api_error(id = "wan_link.health_check.nothing_to_probe", status = 422)]
    HealthCheckNothingToProbe,

    #[error("Health check ICMP targets exceed the maximum of {max}")]
    #[api_error(id = "wan_link.health_check.too_many_targets", status = 422)]
    HealthCheckTooManyTargets { max: usize },

    #[error("Health check reliability ({reliability}) must be between 1 and 100")]
    #[api_error(id = "wan_link.health_check.invalid_reliability", status = 422)]
    HealthCheckInvalidReliability { reliability: u8 },

    #[error(
        "Health check reliability ({reliability}) must not exceed the target count ({target_count})"
    )]
    #[api_error(id = "wan_link.health_check.reliability_exceeds_targets", status = 422)]
    HealthCheckReliabilityExceedsTargets { reliability: u8, target_count: usize },

    #[error("Health check interval_secs must not be 0")]
    #[api_error(id = "wan_link.health_check.zero_interval", status = 422)]
    HealthCheckZeroInterval,

    #[error("Health check timeout_ms ({timeout_ms}) must be between 1 and 10000")]
    #[api_error(id = "wan_link.health_check.invalid_timeout", status = 422)]
    HealthCheckInvalidTimeout { timeout_ms: u16 },

    #[error(
        "Health check timeout_ms ({timeout_ms}) must be smaller than interval_secs ({interval_secs}) in milliseconds"
    )]
    #[api_error(id = "wan_link.health_check.timeout_ge_interval", status = 422)]
    HealthCheckTimeoutAtLeastInterval { timeout_ms: u16, interval_secs: u16 },

    #[error("Health check {field} ({value}) must be between 1 and 100")]
    #[api_error(id = "wan_link.health_check.invalid_threshold", status = 422)]
    HealthCheckInvalidThreshold { field: &'static str, value: u8 },

    #[error("Attach interface '{iface_name}' already has an ethernet-class WAN link")]
    #[api_error(id = "wan_link.duplicate_ethernet_link", status = 409)]
    DuplicateEthernetLink { iface_name: String },

    #[error(
        "Interface '{iface_name}' already uses native PPPoE; disable it before enabling PPPD-based PPPoE"
    )]
    #[api_error(id = "wan_link.pppoe_mode_conflict", status = 409)]
    PppoeModeConflict { iface_name: String },

    #[error("PPPoE interface name '{ppp_iface_name}' is already in use")]
    #[api_error(id = "wan_link.ppp_iface_in_use", status = 409)]
    PppIfaceInUse { ppp_iface_name: String },

    #[error("Attach interface '{iface_name}' cannot be an existing PPP interface")]
    #[api_error(id = "wan_link.attach_is_ppp_device", status = 422)]
    AttachIfaceIsPppDevice { iface_name: String },

    #[error("PPPoE interface '{ppp_iface_name}' conflicts with an existing interface")]
    #[api_error(id = "wan_link.ppp_iface_conflict", status = 409)]
    PppIfaceConflictsWithExisting { ppp_iface_name: String },

    #[error("VLAN {field} ({vid}) must be between 1 and 4094")]
    #[api_error(id = "wan_link.vlan.invalid_vid", status = 422)]
    InvalidVlanId { field: &'static str, vid: u16 },

    #[error("VLAN {field} ({pcp}) must be between 0 and 7")]
    #[api_error(id = "wan_link.vlan.invalid_pcp", status = 422)]
    InvalidVlanPcp { field: &'static str, pcp: u8 },

    #[error("QinQ outer_tpid (0x{tpid:04x}) must be 0x88a8 (802.1ad) or 0x8100 (802.1Q)")]
    #[api_error(id = "wan_link.vlan.invalid_tpid", status = 422)]
    InvalidVlanTpid { tpid: u16 },

    #[error("VLAN interface '{iface_name}' requires a WAN link without additional VLAN tags")]
    #[api_error(id = "wan_link.vlan.nested", status = 422)]
    NestedVlan { iface_name: String },

    #[error(
        "Native VLAN on WAN link is not supported in PPPD mode; attach PPPD to a kernel VLAN interface instead"
    )]
    #[api_error(id = "wan_link.vlan.unsupported_for_pppd", status = 422)]
    VlanUnsupportedForPppd,
}

/// Runtime / live-interface WAN link error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum WanLinkServiceError {
    #[error("WAN link runtime status for '{0}' not found")]
    #[api_error(id = "wan_link.runtime_status_not_found", status = 404)]
    RuntimeStatusNotFound(ConfigId),

    #[error("Attach interface '{iface_name}' not found")]
    #[api_error(id = "wan_link.attach_iface_missing", status = 422)]
    AttachIfaceMissing { iface_name: String },

    #[error("Disable the PPPD link '{0}' before deleting it")]
    #[api_error(id = "wan_link.delete_enabled_pppd", status = 409)]
    DeleteEnabledPppdLink(ConfigId),
}

/// Application-layer WAN link error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum WanLinkError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] WanLinkConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] WanLinkServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
