use std::fmt;
use std::net::Ipv6Addr;

use serde::Serialize;
use uuid::Uuid;

use landscape_macro::LdApiError;

use crate::database::error::DbError;

#[derive(Debug, Serialize)]
pub struct WanReservedPrefixConflictDetails {
    pub lan_network_id: Uuid,
    pub group_id: String,
    pub service_kind: String,
    pub index_range: String,
    pub pool_len: u8,
}

impl fmt::Display for WanReservedPrefixConflictDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LAN IPv6 prefix conflict: network={}, group={}, {} index={} pool_len=/{} overlaps WAN-reserved /64 slot 0",
            self.lan_network_id, self.group_id, self.service_kind, self.index_range, self.pool_len
        )
    }
}

#[derive(Debug, Serialize)]
pub struct PrefixSlotOverlapDetails {
    pub slot_range: String,
    pub left_lan_network_id: Uuid,
    pub left_group_id: String,
    pub left_service_kind: String,
    pub left_index_range: String,
    pub left_pool_len: u8,
    pub right_lan_network_id: Uuid,
    pub right_group_id: String,
    pub right_service_kind: String,
    pub right_index_range: String,
    pub right_pool_len: u8,
}

impl fmt::Display for PrefixSlotOverlapDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LAN IPv6 prefix conflict at /64 slot range {}: network={}, group={}, {} index={} pool_len=/{} overlaps network={}, group={}, {} index={} pool_len=/{}",
            self.slot_range,
            self.left_lan_network_id,
            self.left_group_id,
            self.left_service_kind,
            self.left_index_range,
            self.left_pool_len,
            self.right_lan_network_id,
            self.right_group_id,
            self.right_service_kind,
            self.right_index_range,
            self.right_pool_len
        )
    }
}

/// Pure LAN IPv6 configuration/prefix-validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum LanIPv6ConfigError {
    #[error("LAN IPv6 configuration has been modified. Please refresh and try again.")]
    #[api_error(id = "lan_ipv6.config_conflict", status = 409)]
    ConfigConflict,

    #[error("{0}")]
    #[api_error(id = "lan_ipv6.prefix_conflict.wan_reserved", status = 409, serialize)]
    WanReservedPrefixConflict(Box<WanReservedPrefixConflictDetails>),

    #[error("{0}")]
    #[api_error(id = "lan_ipv6.prefix_conflict.overlap", status = 409, serialize)]
    PrefixSlotOverlap(Box<PrefixSlotOverlapDetails>),

    #[error("PD parent must reference a wan link (link_id is missing)")]
    #[api_error(id = "lan_ipv6.missing_pd_wan_link", status = 422)]
    MissingPdWanLink,

    #[error("IA_NA max_prefix_len ({len}) must be between 1 and 127")]
    #[api_error(id = "lan_ipv6.ia_na_invalid_max_prefix_len", status = 422)]
    IaNaInvalidMaxPrefixLen { len: u8 },

    #[error("IA_NA pool_start ({pool_start}) must keep IID bit 63 clear")]
    #[api_error(id = "lan_ipv6.ia_na_pool_start_exceeds_bound", status = 422)]
    IaNaPoolStartExceedsBound { pool_start: u64 },

    #[error("IA_NA pool_end ({pool_end}) must be > pool_start ({pool_start})")]
    #[api_error(id = "lan_ipv6.ia_na_invalid_pool_range", status = 422)]
    IaNaInvalidPoolRange { pool_start: u64, pool_end: u64 },

    #[error(
        "IA_NA pool_end ({pool_end}) must not exceed the LAN IID exclusive upper bound ({max})"
    )]
    #[api_error(id = "lan_ipv6.ia_na_pool_end_exceeds_bound", status = 422)]
    IaNaPoolEndExceedsBound { pool_end: u64, max: u64 },

    #[error("IA_NA valid_lifetime must be > 0")]
    #[api_error(id = "lan_ipv6.ia_na_zero_valid_lifetime", status = 422)]
    IaNaZeroValidLifetime,

    #[error("IA_NA preferred_lifetime must be <= valid_lifetime")]
    #[api_error(id = "lan_ipv6.ia_na_preferred_exceeds_valid_lifetime", status = 422)]
    IaNaPreferredExceedsValidLifetime,

    #[error("IA_PD delegate_prefix_len ({len}) must be between 1 and 128")]
    #[api_error(id = "lan_ipv6.ia_pd_invalid_delegate_prefix_len", status = 422)]
    IaPdInvalidDelegatePrefixLen { len: u8 },

    #[error("IA_PD valid_lifetime must be > 0")]
    #[api_error(id = "lan_ipv6.ia_pd_zero_valid_lifetime", status = 422)]
    IaPdZeroValidLifetime,

    #[error("IA_PD preferred_lifetime must be <= valid_lifetime")]
    #[api_error(id = "lan_ipv6.ia_pd_preferred_exceeds_valid_lifetime", status = 422)]
    IaPdPreferredExceedsValidLifetime,

    #[error("Prefix group id must not be empty")]
    #[api_error(id = "lan_ipv6.empty_group_id", status = 422)]
    EmptyGroupId,

    #[error("Static parent_prefix_len ({len}) must be between 56 and 63")]
    #[api_error(id = "lan_ipv6.invalid_static_parent_prefix_len", status = 422)]
    InvalidStaticParentPrefixLen { len: u8 },

    #[error("PD expected_pd_len_snapshot ({len}) must be between 1 and 127")]
    #[api_error(id = "lan_ipv6.invalid_pd_expected_len", status = 422)]
    InvalidPdExpectedLen { len: u8 },

    #[error("PD parent link '{link_id}' has no IPv6 PD configuration")]
    #[api_error(id = "lan_ipv6.pd_parent_missing_config", status = 422)]
    PdParentMissingConfig { link_id: Uuid },

    #[error("PD pool_len ({pool_len}) must be between 1 and 64")]
    #[api_error(id = "lan_ipv6.invalid_pd_pool_len", status = 422)]
    InvalidPdPoolLen { pool_len: u8 },

    #[error("PD range end_index ({end_index}) must be >= start_index ({start_index})")]
    #[api_error(id = "lan_ipv6.invalid_pd_index_range", status = 422)]
    InvalidPdIndexRange { start_index: u32, end_index: u32 },

    #[error("{kind} index ({index}) must be >= 1 (subnet 0 is reserved for WAN)")]
    #[api_error(id = "lan_ipv6.reserved_wan_subnet_index", status = 422)]
    ReservedWanSubnetIndex { kind: &'static str, index: u32 },

    #[error("{kind} requires parent_prefix_len ({parent_len}) to be less than 64")]
    #[api_error(id = "lan_ipv6.parent_prefix_too_specific_for_64", status = 422)]
    ParentPrefixTooSpecificFor64 { kind: &'static str, parent_len: u8 },

    #[error("{kind} pool_index ({pool_index}) exceeds available capacity")]
    #[api_error(id = "lan_ipv6.pool_index_exceeds_capacity", status = 422)]
    PoolIndexExceedsCapacity { kind: &'static str, pool_index: u32 },

    #[error("IA_PD pool_len ({pool_len}) must be greater than parent_prefix_len ({parent_len})")]
    #[api_error(id = "lan_ipv6.ia_pd_pool_len_not_greater_than_parent", status = 422)]
    IaPdPoolLenNotGreaterThanParent { pool_len: u8, parent_len: u8 },

    #[error(
        "IA_PD range {start_index}-{end_index} exceeds available capacity for pool_len /{pool_len}"
    )]
    #[api_error(id = "lan_ipv6.ia_pd_range_exceeds_capacity", status = 422)]
    IaPdRangeExceedsCapacity { start_index: u32, end_index: u32, pool_len: u8 },

    #[error("Duplicate prefix group id: {group_id}")]
    #[api_error(id = "lan_ipv6.duplicate_group_id", status = 422)]
    DuplicateGroupId { group_id: String },

    #[error("Prefix group results conflict under the same parent prefix")]
    #[api_error(id = "lan_ipv6.prefix_group_conflict", status = 422)]
    PrefixGroupConflict,

    #[error("lifetime ({lifetime}) must be between 60 and {max} seconds")]
    #[api_error(id = "lan_ipv6.invalid_lifetime", status = 422)]
    InvalidLifetime { lifetime: u32, max: u32 },

    #[error("Slaac mode requires at least one RA prefix group")]
    #[api_error(id = "lan_ipv6.slaac_requires_ra_group", status = 422)]
    SlaacRequiresRaGroup,

    #[error("Slaac mode requires M flag to be 0")]
    #[api_error(id = "lan_ipv6.slaac_requires_m_flag_zero", status = 422)]
    SlaacRequiresMFlagZero,

    #[error("Slaac mode does not allow DHCPv6 to be enabled")]
    #[api_error(id = "lan_ipv6.slaac_disallows_dhcpv6", status = 422)]
    SlaacDisallowsDhcpv6,

    #[error("Stateful mode requires at least one IA_NA prefix group")]
    #[api_error(id = "lan_ipv6.stateful_requires_na_group", status = 422)]
    StatefulRequiresNaGroup,

    #[error("{mode} mode requires M=1 and O=1")]
    #[api_error(id = "lan_ipv6.mode_requires_m_and_o_flags", status = 422)]
    ModeRequiresMAndOFlags { mode: &'static str },

    #[error("{mode} mode requires DHCPv6 configuration")]
    #[api_error(id = "lan_ipv6.mode_requires_dhcpv6_config", status = 422)]
    ModeRequiresDhcpv6Config { mode: &'static str },

    #[error("{mode} mode requires DHCPv6 to be enabled")]
    #[api_error(id = "lan_ipv6.mode_requires_dhcpv6_enabled", status = 422)]
    ModeRequiresDhcpv6Enabled { mode: &'static str },

    #[error("SlaacDhcpv6 mode requires at least one RA prefix group")]
    #[api_error(id = "lan_ipv6.slaac_dhcpv6_requires_ra_group", status = 422)]
    SlaacDhcpv6RequiresRaGroup,

    #[error("SlaacDhcpv6 mode requires RA prefix groups to be ULA (fc00::/7), got: {base_prefix}")]
    #[api_error(id = "lan_ipv6.slaac_dhcpv6_ra_must_be_ula", status = 422)]
    SlaacDhcpv6RaMustBeUla { base_prefix: Ipv6Addr },

    #[error("SlaacDhcpv6 mode requires at least one DHCPv6 prefix group (NA or PD)")]
    #[api_error(id = "lan_ipv6.slaac_dhcpv6_requires_dhcpv6_group", status = 422)]
    SlaacDhcpv6RequiresDhcpv6Group,
}

/// Application-layer LAN IPv6 error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum LanIPv6Error {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] LanIPv6ConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
