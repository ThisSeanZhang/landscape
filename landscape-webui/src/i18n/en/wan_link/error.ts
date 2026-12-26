export default {
  "wan_link.portal_profile_in_use":
    "Detach the profile from these WANs first. {links}",
  "wan_link.portal_profile_not_found": "Portal profile {id} was not found",
  "wan_link.portal_profile_conflict": "Portal profile {name} already exists",
  "wan_link.portal.profile_version_conflict":
    "The profile changed. Review and confirm the latest request destinations.",
  "wan_link.portal.bindings_changed":
    "The linked WANs changed. Review and confirm the updated list before saving again.",
  "wan_link.invalid_portal": "Invalid Portal settings, {reason}",
  "wan_link.not_found": "WAN link not found (ID: {0})",
  "wan_link.runtime_status_not_found":
    "WAN link runtime status not found (ID: {0})",
  "wan_link.in_use":
    "WAN link “{link}” is still in use. Reassign or remove these references first: {references}.",
  "wan_link.unknown_reference":
    "Referenced WAN link '{link_id}' does not exist",
  "wan_link.empty_attach_iface": "Attach interface name must not be empty",
  "wan_link.invalid_attach_iface":
    "WAN interface name '{iface_name}' is invalid or reserved",
  "wan_link.gateway_equals_address":
    "Static WAN IPv4 address {ip} must differ from its gateway",
  "wan_link.lan_address_conflict":
    "Static WAN IPv4 address {ip} is already assigned to a LAN",
  "wan_link.attach_iface_missing": "Attach interface '{iface_name}' not found",
  "wan_link.invalid_chain_id":
    "link_chain_id ({chain_id}) must be 0 (unassigned) or between {min} and {max}",
  "wan_link.empty_ppp_iface": "PPPoE interface name must not be empty",
  "wan_link.invalid_ppp_iface":
    "Invalid or reserved PPPoE interface name '{iface_name}' (1..={max_len} ASCII letters, digits, '-' or '_', without surrounding whitespace)",
  "wan_link.ppp_same_as_attach":
    "PPPoE interface name '{iface_name}' cannot be the same as its attached interface",
  "wan_link.empty_ppp_field": "PPPoE field '{field}' must not be empty",
  "wan_link.ppp_field_too_long":
    "PPPoE field '{field}' exceeds {max_len} characters",
  "wan_link.ppp_field_forbidden_chars":
    "PPPoE field '{field}' contains forbidden characters",
  "wan_link.invalid_expected_pd_len":
    "expected_pd_len ({len}) must be between 56 and 64",
  "wan_link.invalid_mss_clamp_size":
    "clamp_size ({clamp_size}) must be between 536 and 1500",
  "wan_link.health_check.nothing_to_probe":
    "Health check is enabled without probe targets or gateway probing",
  "wan_link.health_check.too_many_targets":
    "Health check ICMP targets exceed the maximum of {max}",
  "wan_link.health_check.invalid_reliability":
    "Health check reliability ({reliability}) must be between 1 and 100",
  "wan_link.health_check.reliability_exceeds_targets":
    "Health check reliability ({reliability}) must not exceed the target count ({target_count})",
  "wan_link.health_check.zero_interval":
    "Health check interval_secs must not be 0",
  "wan_link.health_check.invalid_timeout":
    "Health check timeout_ms ({timeout_ms}) must be between 1 and 10000",
  "wan_link.health_check.timeout_ge_interval":
    "Health check timeout_ms ({timeout_ms}) must be smaller than interval_secs ({interval_secs}) in milliseconds",
  "wan_link.health_check.invalid_threshold":
    "Health check {field} ({value}) must be between 1 and 100",
  "wan_link.duplicate_ethernet_link":
    "Attach interface '{iface_name}' already has an ethernet-class WAN link",
  "wan_link.pppoe_mode_conflict":
    "Interface '{iface_name}' already uses native PPPoE; disable it before enabling PPPD-based PPPoE",
  "wan_link.ppp_iface_in_use":
    "PPPoE interface name '{ppp_iface_name}' is already in use",
  "wan_link.attach_is_ppp_device":
    "Attach interface '{iface_name}' cannot be an existing PPP interface",
  "wan_link.ppp_iface_conflict":
    "PPPoE interface '{ppp_iface_name}' conflicts with an existing interface",
  "wan_link.vlan.invalid_vid":
    "VLAN {field} ({vid}) must be between 1 and 4094",
  "wan_link.vlan.invalid_pcp": "VLAN {field} ({pcp}) must be between 0 and 7",
  "wan_link.vlan.invalid_tpid":
    "QinQ outer_tpid ({tpid}) must be 0x88a8 (802.1ad) or 0x8100 (802.1Q)",
  "wan_link.vlan.nested":
    "VLAN interface '{iface_name}' already handles tagging. Use a WAN link without additional VLAN tags.",
  "wan_link.vlan.unsupported_for_pppd":
    "Native VLAN on WAN link is not supported in PPPD mode; attach PPPD to a kernel VLAN interface instead",
  "wan_link.delete_enabled_pppd":
    "Disable the PPPD link '{0}' before deleting it",
  "wan_shaper.not_found": "WAN link shaper '{0}' not found",
  "wan_shaper.unknown_reference":
    "Referenced WAN link '{link_id}' does not exist",
  "wan_shaper.duplicate_link":
    "WAN link '{link_id}' already has a shaper configured",
  "wan_shaper.invalid_egress_kbps":
    "egress_kbps ({value}) must be between 1 and {max} when enabled",
  "wan_shaper.invalid_overhead": "overhead ({value}) must be within -64..=256",
  "wan_shaper.invalid_mpu": "mpu ({value}) must be at most 256",
};
