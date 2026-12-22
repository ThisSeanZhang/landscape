export default {
  "dhcp.config_not_found": "DHCPv4 service config for '{id}' not found",
  "dhcp.ip_conflict":
    "DHCP IP range conflict with LAN '{conflict_network_id}': {range_start} - {range_end}",
  "dhcp.invalid_network_mask": "Network mask ({mask}) must be between 1 and 30",
  "dhcp.invalid_server_ip":
    "Server IP ({ip}) is not a usable host in the /{mask} subnet",
  "dhcp.range_start_out_of_subnet":
    "IP range start ({ip}) is not in the /{mask} subnet",
  "dhcp.range_start_equals_server_ip":
    "IP range start ({ip}) must not equal server IP",
  "dhcp.range_includes_server_ip":
    "The DHCP pool must exclude the server IP ({ip})",
  "dhcp.range_end_out_of_subnet":
    "IP range end ({ip}) is not in the /{mask} subnet",
  "dhcp.invalid_range_order":
    "IP range end ({end}) must be >= IP range start ({start})",
  "dhcp.zero_lease_time": "Address lease time must be greater than 0",
  "dhcp.empty_option_value": "{option} must not be empty",
  "dhcp.non_ascii_option_value": "{option} must contain only ASCII characters",
  "dhcp.option_value_too_long": "{option} is too long ({len} bytes, max {max})",
  "dhcp.invalid_ntp_servers":
    "Option 42 requires 1 to 63 valid unicast IPv4 addresses",
  "dhcp.invalid_vendor_hex":
    "VendorExtensions must be an even-length hexadecimal string",
  "dhcp.invalid_relay_agent_info":
    "RelayAgentInformation payload is empty or exceeds 255 bytes",
  "dhcp.invalid_dnr_domain": "Invalid DNR domain '{domain}'",
  "dhcp.invalid_dnr_ipv4": "Invalid DNR IPv4 address '{ip}'",
  "dhcp.invalid_dnr_port": "DNR port must be between 1 and 65535",
  "dhcp.invalid_dnr_doh_path":
    "DNR DoH path must be an ASCII path starting with '/'",
  "dhcp.duplicate_custom_option": "Duplicate custom DHCP option code {code}",
  "dhcp.protocol_reserved_filter_option":
    "DHCP option code {code} ({name}) is protocol-reserved and cannot be filtered",
  "dhcp.server_managed_filter_option":
    "DHCP option code {code} ({name}) is server-managed and cannot be filtered",
  "dhcp.duplicate_filter_option": "Duplicate filter DHCP option code {code}",
};
