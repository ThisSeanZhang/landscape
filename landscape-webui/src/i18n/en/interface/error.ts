export default {
  "iface.external_bridge_members":
    "Detach external ports ({members}) before deleting bridge “{name}”.",
  "iface.unmanaged": "Manage interface '{name}' first.",
  "iface.external_device":
    "Landscape cannot create or delete external device '{name}'.",
  "iface.in_use": "Remove services and port associations from '{name}' first.",
  "iface.not_found": "Interface '{0}' not found",
  "iface.zone_mismatch":
    "Service '{service_name}' cannot be configured on interface '{iface_name}': zone mismatch",
  "iface.empty_bridge_name": "Bridge interface name must not be empty",
  "iface.invalid_bridge_name":
    "Invalid bridge name '{name}'. Use 1–{max_len} ASCII letters, digits, '-' or '_'. External bridge names may also contain dots. The names 'lo', '.' and '..' are reserved.",
  "iface.bridge_already_exists": "Interface '{name}' already exists",
  "iface.not_a_bridge": "Interface '{name}' is not a managed bridge",
  "iface.empty_vlan_name": "VLAN interface name must not be empty",
  "iface.invalid_vlan_name":
    "Invalid VLAN interface name '{name}' (1..={max_len} ASCII letters, digits, '.', '-' or '_', not 'lo', and without surrounding whitespace)",
  "iface.invalid_vlan_id": "Invalid VLAN ID {vlan_id} (expected 1..=4094)",
  "iface.vlan_parent_zone":
    "Interface '{name}' must be LAN or unassigned and outside any custom bridge to host VLAN interfaces.",
  "iface.has_vlan_children":
    "Remove VLAN interface '{child}' from '{name}' before changing the parent's role.",
  "iface.invalid_vlan_parent": "Invalid VLAN parent interface '{name}'",
  "iface.vlan_already_exists": "VLAN interface '{name}' already exists",
  "iface.not_a_vlan": "Interface '{name}' is not a managed VLAN",
  "iface.cannot_create_dev":
    "Interface '{name}' is not a creatable virtual device (bridge or VLAN)",
  "iface.still_present":
    "Interface '{name}' still exists in the system and cannot be deleted as an offline config",
  "iface.not_manageable":
    "Interface '{name}' cannot be managed; only physical NICs, bridges and VLANs are supported",
  "iface.invalid_cpu_balance_mask": "Invalid {field} CPU mask '{value}'",
  "iface.create_bridge_failed": "Failed to create bridge '{name}'",
  "iface.delete_bridge_failed": "Failed to delete bridge '{name}'",
  "iface.vlan.create_vlan_kernel_unsupported":
    "Failed to create VLAN '{name}': kernel VLAN support is unavailable (missing 8021q module or CONFIG_VLAN_8021Q). Run 'modprobe 8021q' on the host or use a kernel with VLAN support.",
  "iface.vlan.create_vlan_permission_denied":
    "Failed to create VLAN '{name}': permission denied ({detail}). Make sure Landscape is running as root.",
  "iface.vlan.create_vlan_already_exists":
    "Failed to create VLAN '{name}': an interface with the same name already exists.",
  "iface.vlan.create_vlan_parent_not_found":
    "Failed to create VLAN '{name}': parent interface not found.",
  "iface.vlan.create_vlan_parent_down":
    "Failed to create VLAN '{name}': parent interface is down.",
  "iface.vlan.create_vlan_failed": "Failed to create VLAN '{name}': {detail}",
  "iface.delete_vlan_failed": "Failed to delete VLAN '{name}'",
  "iface.set_controller_failed":
    "Failed to update bridge controller for interface '{iface_name}'",
  "iface.change_status_failed":
    "Failed to change link state for interface '{iface_name}'",
  "iface.change_wifi_mode_failed":
    "Failed to switch Wi-Fi mode for interface '{iface_name}'",
  "iface.set_cpu_balance_failed":
    "Failed to apply CPU soft balance for interface '{iface_name}'",
};
