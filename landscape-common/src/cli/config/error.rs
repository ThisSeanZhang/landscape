#[derive(Debug, thiserror::Error)]
pub enum ConfigCliError {
    #[error("--{0} must not be empty when provided")]
    EmptyAdminCredential(&'static str),
    #[error("--admin-user '{0}' is invalid (1-64 chars, no whitespace or control characters)")]
    InvalidAdminUsername(String),
    #[error("--admin-pass must be at most {0} bytes")]
    AdminPasswordTooLong(usize),
    #[error("failed to hash --admin-pass: {0}")]
    AdminPasswordHash(String),
    #[error("invalid or reserved interface name '{0}' for --external-iface")]
    InvalidExternalIface(String),
    #[error("--external-iface '{0}' is already assigned to WAN or LAN")]
    ConflictingExternalIface(String),
    #[error("--wan-ip is required for --wan-mode static (format: <ip>/<prefix>)")]
    MissingWanIp,
    #[error("--wan-gateway is required for --wan-mode static")]
    MissingWanGateway,
    #[error("--{0} requires --wan-mode static")]
    RequiresStaticWan(&'static str),
    #[error("--wan-pcp requires --wan-vid")]
    MissingWanVid,
    #[error("invalid WAN configuration: {0}")]
    InvalidWanConfig(String),
    #[error("--{0} requires --wan-pd")]
    MissingWanPd(&'static str),
    #[error("--wan-pd-mac must be a nonzero unicast MAC in xx:xx:xx:xx:xx:xx format")]
    InvalidPdMac,
    #[error("--pppoe-username and --pppoe-password are required for --wan-mode {0}")]
    MissingPppoeCredentials(&'static str),
    #[error("--pppoe-mtu must be between 576 and 1492, got {0}")]
    InvalidPppoeMtu(u32),
    #[error("invalid CIDR '{0}', expected <ip>/<prefix>")]
    InvalidCidr(String),
    #[error("invalid IP address '{0}'")]
    InvalidIp(String),
    #[error("invalid prefix length '{0}'")]
    InvalidPrefix(String),
    #[error("invalid DHCP range '{0}', expected <start> or <start>-<end>")]
    InvalidDhcpRange(String),
    #[error(
        "unknown service '{0}', expected one of: {known}", known = super::KNOWN_SERVICES.join(", ")
    )]
    UnknownService(String),
    #[error("service '{0}' appears in both --enable and --disable")]
    ConflictingService(String),
    #[error("invalid static NAT mapping '{0}', expected <wan_port>:<lan_port>")]
    InvalidStaticNat(String),
    #[error("invalid static NAT configuration: {0}")]
    InvalidStaticNatConfig(String),
    #[error("--lan-vid must be between 1 and 4094, got {0}")]
    InvalidLanVid(u16),
    #[error("--lan-tagged-member requires --lan-vid")]
    MissingLanVid,
    #[error("interface '{0}' cannot be both --lan-member and --lan-tagged-member")]
    ConflictingLanMember(String),
    #[error("--lan-ipv6 slaac requires --wan-iface and --wan-pd")]
    MissingSlaacParent,
    #[error(
        "--lan-ipv6 slaac requires --wan-pd-len 56-63 because the first /64 is reserved for WAN"
    )]
    InsufficientPdSpace,
    #[error(
        "--lan-ip cannot be used with --no-lan-dhcp because DHCPv4 manages the LAN IPv4 address"
    )]
    LanIpWithoutDhcp,
    #[error("--{0} cannot be used with --no-lan-dhcp")]
    DhcpOptionWithoutDhcp(&'static str),
    #[error("LAN member interface '{0}' must differ from --wan-iface and the LAN bridge")]
    InvalidLanMember(String),
    #[error("invalid DHCP configuration: {0}")]
    InvalidDhcpConfig(String),
    #[error("init config at {0} already exists; pass --force to overwrite")]
    AlreadyExists(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to serialize init config: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error(transparent)]
    InitConfig(#[from] crate::domain::init::InitConfigError),
}
