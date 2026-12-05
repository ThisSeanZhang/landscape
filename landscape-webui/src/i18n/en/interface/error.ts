export default {
  "iface.not_found": "Interface '{0}' not found",
  "iface.zone_mismatch":
    "Service '{service_name}' cannot be configured on interface '{iface_name}': zone mismatch",
  "iface.empty_bridge_name": "Bridge interface name must not be empty",
  "iface.invalid_bridge_name":
    "Invalid bridge interface name '{name}' (1..={max_len} ASCII letters, digits, '-' or '_', not 'lo', and without surrounding whitespace)",
  "iface.bridge_already_exists": "Interface '{name}' already exists",
  "iface.not_a_bridge": "Interface '{name}' is not a managed bridge",
  "iface.invalid_cpu_balance_mask": "Invalid {field} CPU mask '{value}'",
  "iface.empty_name": "{field} cannot be empty",
  "iface.name_too_long":
    "{field} '{name}' exceeds maximum length of {max_len} bytes",
  "iface.invalid_name": "{field} '{name}' is not a valid Linux interface name",
  "iface.self_controller": "Interface '{name}' cannot attach to itself",
  "iface.duplicate_config": "Duplicate interface config '{name}'",
  "iface.invalid_vlan_id":
    "VLAN ID must be between {min} and {max}, got {vlan_id}",
  "iface.vlan_self_parent":
    "VLAN interface '{name}' cannot use itself as parent_dev_name",
  "iface.vlan_already_exists": "Interface '{name}' already exists",
  "iface.duplicate_vlan_tuple":
    "VLAN ID {vlan_id} on parent '{parent_dev_name}' already exists as '{existing_name}'",
  "iface.vlan_parent_cycle": "VLAN parent chain for '{name}' contains a cycle",
  "iface.vlan_loopback_parent":
    "Loopback interface cannot be used as VLAN parent",
  "iface.not_a_vlan": "Interface '{name}' is not a managed VLAN device",
  "iface.kernel_not_a_vlan":
    "Kernel interface '{name}' is not a VLAN device ({dev_kind})",
  "iface.has_child_vlans":
    "Interface '{name}' cannot be deleted while child VLAN '{child_name}' depends on it",
  "iface.create_bridge_failed": "Failed to create bridge '{name}'",
  "iface.delete_bridge_failed": "Failed to delete bridge '{name}'",
  "iface.create_vlan_failed": "Failed to create VLAN interface '{name}'",
  "iface.delete_vlan_failed": "Failed to delete VLAN interface '{name}'",
  "iface.set_controller_failed":
    "Failed to update bridge controller for interface '{iface_name}'",
  "iface.change_status_failed":
    "Failed to change link state for interface '{iface_name}'",
  "iface.change_wifi_mode_failed":
    "Failed to switch Wi-Fi mode for interface '{iface_name}'",
  "iface.set_cpu_balance_failed":
    "Failed to apply CPU soft balance for interface '{iface_name}'",
};
