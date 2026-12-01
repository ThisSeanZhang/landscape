export default {
  "static_nat.not_found": "Static NAT mapping not found (ID: {0})",
  "static_nat.device_not_found":
    "Device referenced in static NAT config does not exist (ID: {0})",
  "static_nat.device_missing_ipv4":
    "Device does not have an IPv4 address (ID: {0})",
  "static_nat.device_missing_ipv6":
    "Device does not have an IPv6 address (ID: {0})",
  "static_nat.invalid_target":
    "Static NAT target must resolve to a valid target: {0}",
  "static_nat.empty_port_mappings":
    "Static NAT port mappings must not be empty when enabled",
  "static_nat.missing_lan_target":
    "Enabled static NAT mapping must define a LAN target",
  "static_nat.empty_device_target":
    "Device target must select at least one valid enrolled device",
  "static_nat.invalid_device_target":
    "Device target must select a valid enrolled device",
  "static_nat.duplicate_device_target":
    "Device target must not contain duplicate devices",
  "static_nat.zero_port": "{field}[{index}] must not be 0",
  "static_nat.duplicate_port": "Port {port} at index {index} is duplicated",
  "static_nat.invalid_protocol":
    "Protocol {protocol} at index {index} must be 6 (TCP) or 17 (UDP)",
  "static_nat.target_missing_ipv4_address":
    "Enabled IPv4 static NAT mapping requires an IPv4-capable target",
  "static_nat.target_missing_ipv6_address":
    "Enabled IPv6 static NAT mapping requires an IPv6-capable target",
  "static_nat.local_target_all_ports_unsupported":
    "Local target does not support opening all ports",
  "static_nat.port_conflict":
    "Static NAT port {port} conflicts with dynamic range on '{iface_name}' (protocol {protocol}, range {start}-{end})",
  "static_nat.port_in_dynamic_range":
    "Static NAT mapping {mapping_id} port {port} overlaps with dynamic protocol {protocol} range {start}-{end}",
  "static_nat.static_port_conflict":
    "Static NAT port {port} (protocol {protocol}) is already used by enabled mapping {other_id}",
  "static_nat.internal": "Static NAT internal server error",
  "nat.port_start_zero": "{name} start port must be > 0",
  "nat.port_range_invalid":
    "{name} start ({start}) must be less than end ({end})",
};
