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
  "iface.create_bridge_failed": "Failed to create bridge '{name}'",
  "iface.delete_bridge_failed": "Failed to delete bridge '{name}'",
  "iface.set_controller_failed":
    "Failed to update bridge controller for interface '{iface_name}'",
  "iface.change_status_failed":
    "Failed to change link state for interface '{iface_name}'",
  "iface.change_wifi_mode_failed":
    "Failed to switch Wi-Fi mode for interface '{iface_name}'",
  "iface.set_cpu_balance_failed":
    "Failed to apply CPU soft balance for interface '{iface_name}'",
};
