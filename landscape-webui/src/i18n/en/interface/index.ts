export default {
  adopt: "Manage interface",
  confirm_adopt: "Confirm management",
  release: "Stop managing",
  clear_attachment: "Clear saved attachment",
  saved_attachment: "Saved bridge",
  keep_attachment: "The port will stay attached to {name}.",
  release_attachment:
    "In Topology relationship, disconnect from {name} or clear its saved attachment if it is no longer active.",
  release_hint:
    "Remove the interface configuration and keep the system device and direct LAN binding. Remove attached services and LAN memberships first.",
  adopt_zone: "Zone",
  bound_lan:
    "This interface is bound directly to a LAN and will remain in the LAN zone.",
  lifecycle_help:
    "Choose who creates and restores the device. Ports added by other programs remain under their control.",
  external_master:
    "Another program attached this interface to “{name}”. Detach it there before switching to WAN.",
  external_port: "External port",
  external_ports:
    "External ports ({members}) are attached. Detach them in the program that manages them before deleting this bridge.",
  lifecycle: "Device management",
  external: "Configuration only",
  landscape: "Landscape manages the device",
  external_hint:
    "The system or another program creates the device. Landscape will never recreate or delete it.",
  landscape_hint:
    "Landscape recreates the device at startup if it is missing. You can also delete it from the console.",
  create_wan: "New WAN Link",
  edit_wan: "Edit WAN Link",
  need_wan: "New WAN Link (WAN zone required)",
  native_conflict:
    "Native PPPoE cannot share an interface with a direct IP link or pppd.",
  duplicate:
    "A link already uses these tags on this interface. Change the VLAN ID or edit the existing link.",
  link_name: "Link name",
  access: "Connection type",
  encapsulation: "VLAN encapsulation",
  nested_vlan:
    "This interface already handles VLAN tagging. Remove the extra tags to save this link.",
  remove_tags: "Remove extra tags",
  untagged: "Untagged",
  vlan_help:
    "Add tags directly to this link without creating a VLAN interface. For a VLAN sub-interface, usually choose Untagged.",
  pcp_help:
    "Priority in the VLAN tag, from 0 to 7. Leave at 0 unless your ISP specifies a value.",
  outer: "Outer",
  inner: "Inner",
  invalid_vlan:
    "Enter a whole number from 1 to 4094 for each VLAN ID and 0 to 7 for PCP.",
  remove_wan:
    "Delete WAN link “{name}” and its services? This will disconnect the link.",
  link_missing: "Link no longer exists. Refresh the page.",
  tpid_help:
    "Protocol identifier for the outer tag. Use 0x88A8 unless your ISP specifies a different value.",
  title: "Interface IPv4 Configuration Mode",
  mode_none: "None",
  mode_static: "Static IP",
  mode_pppoe_native: "PPPoE (Native)",
  mode_dhcp_client: "DHCP Client",
  pppoe_native_warn_1:
    "Please confirm whether the current interface supports native XDP.",
  pppoe_native_warn_2: "If not, use pppd mode for higher performance",
  static_ip: "Static IP",
  enable_ppp: "Enable PPP dialing",
  ppp_ipcp_hint:
    "PPP negotiates an IPv4 address using IPCP. Stopping the session stops both address families and keeps your IPv6 settings.",
  set_default_route: "Set default route",
  yes: "Yes",
  no: "No",
  route_ip: "Route IP",
  username: "Username",
  password: "Password",
  invalid_pppoe_mtu: "MTU must be an integer from 576 to 1492",
  mtu: "MTU (Negotiation only, requires additional MSS clamping)",
  ac_name: "AC name (optional)",
  ac_name_tip:
    "Connect only to a matching access concentrator. Leave blank unless your ISP specifies a name.",
  dhcp_warn:
    "If firewall is enabled on this interface, configure rules to allow port 68",
  dhcp_hostname: "Hostname used in DHCP request",
  update: "Update",
  current_zone: "Current zone · {name}",
  change_zone_title: "Change Interface Zone",
  shared_rate: "Shared port traffic · {name}",
  preview_failed: "Could not load network settings. Try again.",
  partial_check:
    "Some details are unavailable. The server will check references again on save.",
  removed_links: "Links and services to be deleted",
  shaping: "Includes traffic shaping",
  references: "Reassign or remove these references before continuing.",
  direct: "Direct",
  vlan_parent_required: "New VLAN interface (requires LAN or Unassigned)",
  vlan_bridge_conflict: "New VLAN interface (detach from the bridge first)",
  vlan_parent_conflict:
    "Remove these VLAN interfaces before switching their parent to WAN.",
  lan_conflict:
    "Detach this interface from the following LANs before leaving the LAN zone.",
  keep_lan: "LAN bindings to keep",
  keep_children: "VLAN interfaces and settings to keep",
  change_zone_warning_1:
    "Changing zones removes existing WAN routing and Wi-Fi service settings on this interface and may interrupt connectivity.",
  change_zone_warning_2:
    "If this interface is managed in /etc/network/interfaces, consider setting its IP mode to manual.",
  zone_undefined: "Unassigned",
  console_parse_bitmask_failed: "Failed to parse bitmask:",
  console_get_config_failed: "Failed to get config:",
  console_save_config_failed: "Failed to save config:",
};
