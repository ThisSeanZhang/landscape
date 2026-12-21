export default {
  "enrolled_device.not_found": "Enrolled device not found (ID: {0})",
  "enrolled_device.invalid_icon":
    "Use a static PNG up to 128 × 128 pixels and 64 KiB",
  "enrolled_device.tag_ids_required":
    "Create tags first, then save the device with their IDs.",
  "enrolled_device.empty_tag_name": "Tag name cannot be empty",
  "enrolled_device.tag_name_conflict": "A tag named “{name}” already exists",
  "enrolled_device.invalid_tag_color": "Use a six-digit hex color",
  "enrolled_device.tag_not_found": "Tag not found. Refresh and try again.",
  "enrolled_device.empty_hostname": "Hostname cannot be empty",
  "enrolled_device.invalid_hostname": "Invalid hostname '{hostname}'",
  "enrolled_device.hostname_too_long":
    "Hostname '{hostname}' exceeds DNS length limits",
  "enrolled_device.hostname_conflict":
    "Hostname '{hostname}' is already used by another device",
  "enrolled_device.mac_conflict":
    "MAC address {mac} already has an existing binding",
  "enrolled_device.invalid_ipv4": "Invalid IPv4 address '{ipv4}'",
  "enrolled_device.reserved_ipv4":
    "IPv4 address {ipv4} is reserved and cannot be used for static binding",
  "enrolled_device.ipv4_out_of_range":
    "IPv4 address {ipv4} is not within the DHCP range of LAN '{lan_network_id}'",
  "enrolled_device.ipv4_conflict":
    "IPv4 address {ipv4} is already assigned to MAC {existing_mac}",
  "enrolled_device.reserved_ipv6":
    "IPv6 address :: is reserved and cannot be used for static binding",
  "enrolled_device.ipv6_not_host_suffix":
    "Static IPv6 '{ipv6}' must be a /64 host suffix (e.g. ::100) — prefix must be omitted",
  "enrolled_device.ipv6_invalid_lan_iid":
    "Static IPv6 host suffix '{ipv6}' must keep IID bit 63 clear (e.g. ::7fff:ffff:ffff:ffff)",
  "enrolled_device.ipv6_conflict":
    "IPv6 address {ipv6} is already assigned to MAC {existing_mac}",
};
