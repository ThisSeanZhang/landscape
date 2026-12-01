export default {
  "lan_ipv6.config_conflict":
    "LAN IPv6 configuration has been modified. Please refresh and try again",
  "lan_ipv6.prefix_conflict.wan_reserved":
    "{service_kind} prefix index {index_range} (/{pool_len}) on {iface_name} (group {group_id}) occupies WAN-reserved /64 slot 0",
  "lan_ipv6.prefix_conflict.overlap":
    "LAN IPv6 /64 slot {slot_range} conflict: {left_service_kind} index {left_index_range} (/{left_pool_len}) on {left_iface_name} (group {left_group_id}) overlaps {right_service_kind} index {right_index_range} (/{right_pool_len}) on {right_iface_name} (group {right_group_id})",
  "lan_ipv6.missing_pd_wan_link":
    "PD parent must reference a WAN link (link_id is missing)",
  "lan_ipv6.ia_na_invalid_max_prefix_len":
    "IA_NA max_prefix_len ({len}) must be between 1 and 127",
  "lan_ipv6.ia_na_pool_start_exceeds_bound":
    "IA_NA pool_start ({pool_start}) must keep IID bit 63 clear",
  "lan_ipv6.ia_na_invalid_pool_range":
    "IA_NA pool_end ({pool_end}) must be greater than pool_start ({pool_start})",
  "lan_ipv6.ia_na_pool_end_exceeds_bound":
    "IA_NA pool_end ({pool_end}) must not exceed the LAN IID exclusive upper bound ({max})",
  "lan_ipv6.ia_na_zero_valid_lifetime":
    "IA_NA valid_lifetime must be greater than 0",
  "lan_ipv6.ia_na_preferred_exceeds_valid_lifetime":
    "IA_NA preferred_lifetime must be less than or equal to valid_lifetime",
  "lan_ipv6.ia_pd_invalid_delegate_prefix_len":
    "IA_PD delegate_prefix_len ({len}) must be between 1 and 128",
  "lan_ipv6.ia_pd_zero_valid_lifetime":
    "IA_PD valid_lifetime must be greater than 0",
  "lan_ipv6.ia_pd_preferred_exceeds_valid_lifetime":
    "IA_PD preferred_lifetime must be less than or equal to valid_lifetime",
  "lan_ipv6.empty_group_id": "Prefix group ID must not be empty",
  "lan_ipv6.invalid_static_parent_prefix_len":
    "Static parent prefix length ({len}) must be between 56 and 63",
  "lan_ipv6.invalid_pd_expected_len":
    "PD expected prefix length ({len}) must be between 1 and 127",
  "lan_ipv6.pd_parent_missing_config":
    "PD parent link '{link_id}' has no IPv6 PD configuration",
  "lan_ipv6.invalid_pd_pool_len":
    "PD pool_len ({pool_len}) must be between 1 and 64",
  "lan_ipv6.invalid_pd_index_range":
    "PD range end_index ({end_index}) must be >= start_index ({start_index})",
  "lan_ipv6.reserved_wan_subnet_index":
    "{kind} index ({index}) must be >= 1 (subnet 0 is reserved for WAN)",
  "lan_ipv6.parent_prefix_too_specific_for_64":
    "{kind} requires parent prefix length ({parent_len}) to be less than 64",
  "lan_ipv6.pool_index_exceeds_capacity":
    "{kind} pool_index ({pool_index}) exceeds available capacity",
  "lan_ipv6.ia_pd_pool_len_not_greater_than_parent":
    "IA_PD pool_len ({pool_len}) must be greater than parent prefix length ({parent_len})",
  "lan_ipv6.ia_pd_range_exceeds_capacity":
    "IA_PD range {start_index}-{end_index} exceeds available capacity for /{pool_len}",
  "lan_ipv6.duplicate_group_id": "Duplicate prefix group ID '{group_id}'",
  "lan_ipv6.prefix_group_conflict":
    "Prefix group results conflict under the same parent prefix",
  "lan_ipv6.invalid_lifetime":
    "Lifetime ({lifetime}) must be between 60 and {max} seconds",
  "lan_ipv6.slaac_requires_ra_group":
    "SLAAC mode requires at least one RA prefix group",
  "lan_ipv6.slaac_requires_m_flag_zero": "SLAAC mode requires M flag to be 0",
  "lan_ipv6.slaac_disallows_dhcpv6":
    "SLAAC mode does not allow DHCPv6 to be enabled",
  "lan_ipv6.stateful_requires_na_group":
    "Stateful mode requires at least one IA_NA prefix group",
  "lan_ipv6.mode_requires_m_and_o_flags": "{mode} mode requires M=1 and O=1",
  "lan_ipv6.mode_requires_dhcpv6_config":
    "{mode} mode requires DHCPv6 configuration",
  "lan_ipv6.mode_requires_dhcpv6_enabled":
    "{mode} mode requires DHCPv6 to be enabled",
  "lan_ipv6.slaac_dhcpv6_requires_ra_group":
    "SLAAC+DHCPv6 mode requires at least one RA prefix group",
  "lan_ipv6.slaac_dhcpv6_ra_must_be_ula":
    "SLAAC+DHCPv6 mode requires RA prefix groups to use ULA (fc00::/7), got {base_prefix}",
  "lan_ipv6.slaac_dhcpv6_requires_dhcpv6_group":
    "SLAAC+DHCPv6 mode requires at least one DHCPv6 prefix group (NA or PD)",
  "lan_ipv6.internal": "Failed to update LAN IPv6 configuration",
};
