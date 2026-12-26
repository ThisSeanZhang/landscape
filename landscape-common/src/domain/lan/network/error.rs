use landscape_macro::LdApiError;

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum LanNetworkConfigError {
    #[error("LAN configuration saved. Kernel update pending retry.")]
    #[api_error(id = "lan_network.apply_pending", status = 503)]
    ApplyPending,

    #[error("LAN network ID cannot be nil")]
    #[api_error(id = "lan_network.invalid_id", status = 422)]
    InvalidId,

    #[error("Duplicate LAN network ID '{id}'")]
    #[api_error(id = "lan_network.duplicate_id", status = 422)]
    DuplicateId { id: uuid::Uuid },

    #[error("Interface '{iface_name}' appears more than once in LAN '{id}'")]
    #[api_error(id = "lan_network.duplicate_member", status = 422)]
    DuplicateMember { id: uuid::Uuid, iface_name: String },

    #[error("Invalid static route address family or prefix length")]
    #[api_error(id = "lan_network.invalid_route", status = 422)]
    InvalidRoute,

    #[error("LAN VID ({vid}) must be between 1 and 4094")]
    #[api_error(id = "lan_network.invalid_vid", status = 422)]
    InvalidVid { vid: u16 },

    #[error("LAN PCP ({pcp}) must be between 0 and 7")]
    #[api_error(id = "lan_network.invalid_pcp", status = 422)]
    InvalidPcp { pcp: u8 },

    #[error("LAN MAC must be a non-zero unicast address")]
    #[api_error(id = "lan_network.invalid_mac", status = 422)]
    InvalidMac,

    #[error("Invalid LAN member interface name '{iface_name}'")]
    #[api_error(id = "lan_network.invalid_iface_name", status = 422)]
    InvalidIfaceName { iface_name: String },

    #[error(
        "LAN interface '{iface_name}' must support Ethernet and have a non-zero unicast MAC address"
    )]
    #[api_error(id = "lan_network.unsupported_interface", status = 422)]
    UnsupportedInterface { iface_name: String },

    #[error("VID {vid} is already used by '{owner}'")]
    #[api_error(id = "lan_network.vid_in_use", status = 409)]
    VidInUse { vid: u16, owner: String },

    #[error("LAN network '{id}' does not exist")]
    #[api_error(id = "lan_network.unknown_network", status = 422)]
    UnknownNetwork { id: uuid::Uuid },

    #[error("Interface '{iface_name}' cannot be a LAN member")]
    #[api_error(id = "lan_network.invalid_member", status = 422)]
    InvalidMember { iface_name: String },

    #[error("VLAN interfaces and WiFi APs only support untagged LAN membership ('{iface_name}')")]
    #[api_error(id = "lan_network.untagged_only", status = 422)]
    UntaggedOnly { iface_name: String },

    #[error("Interface '{iface_name}' already has an untagged LAN")]
    #[api_error(id = "lan_network.duplicate_untagged", status = 409)]
    DuplicateUntagged { iface_name: String },

    #[error("Interface '{iface_name}' supports at most {max} tagged LANs")]
    #[api_error(id = "lan_network.too_many_tagged", status = 422)]
    TooManyTagged { iface_name: String, max: usize },

    #[error("Interface '{iface_name}' is still a LAN member")]
    #[api_error(id = "lan_network.iface_in_use", status = 409)]
    IfaceInUse { iface_name: String },

    #[error("Orphan LAN service '{id}' no longer exists")]
    #[api_error(id = "lan_network.orphan_not_found", status = 404)]
    OrphanNotFound { id: uuid::Uuid },

    #[error("LAN network '{id}' already has a {kind} configuration")]
    #[api_error(id = "lan_network.service_exists", status = 409)]
    ServiceExists { id: uuid::Uuid, kind: String },

    #[error("LAN network '{id}' is managed by a container network")]
    #[api_error(id = "lan_network.managed_by_container", status = 409)]
    ManagedByContainer { id: uuid::Uuid },
}
