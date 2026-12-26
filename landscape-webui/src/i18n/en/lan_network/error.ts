export default {
  "lan_network.duplicate_id": "LAN ID {id} appears more than once.",
  "lan_network.duplicate_member":
    "Interface {iface_name} appears more than once in LAN {id}.",
  "lan_network.invalid_route":
    "The next hop and subnet must use the same address family and a valid prefix length.",
  "lan_network.apply_pending":
    "The LAN configuration was saved. Landscape will retry applying it automatically.",
  "lan_network.duplicate_untagged":
    "Interface {iface_name} already has an untagged LAN.",
  "lan_network.too_many_tagged":
    "Interface {iface_name} supports at most {max} tagged LANs.",
  "lan_network.invalid_id": "Select a valid LAN.",
  "lan_network.invalid_iface_name": "Invalid LAN interface name {iface_name}.",
  "lan_network.unsupported_interface":
    "Interface {iface_name} cannot host a LAN. Choose an Ethernet interface with a non-zero unicast MAC address.",
  "lan_network.invalid_mac": "Enter a non-zero unicast MAC address.",
  "lan_network.invalid_member": "Interface {iface_name} cannot join this LAN.",
  "lan_network.invalid_pcp": "PCP {pcp} must be between 0 and 7.",
  "lan_network.invalid_vid": "VID {vid} must be between 1 and 4094.",
  "lan_network.untagged_only":
    "Interface {iface_name} can only join a LAN in untagged mode.",
  "lan_network.vid_in_use": "VID {vid} is already used by {owner}.",
  "lan_network.iface_in_use": "Interface {iface_name} is still used by a LAN.",
  "lan_network.orphan_not_found":
    "This configuration has already been handled. Refresh the page.",
  "lan_network.service_exists":
    "The target LAN already has this service configured. Select another LAN.",
  "lan_network.unknown_network": "The selected LAN no longer exists.",
  "lan_network.managed_by_container":
    "This LAN is managed by a container network. Manage its lifecycle in Container Networks.",
};
