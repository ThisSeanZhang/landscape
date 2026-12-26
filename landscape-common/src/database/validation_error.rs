use landscape_macro::LdApiError;

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum ServiceConfigError {
    #[error("{service_name} service config not found")]
    #[api_error(id = "service.config_not_found", status = 404)]
    NotFound { service_name: &'static str },

    /// Domain-specific config validation error, transparently delegated so its
    /// own `error_id`/status/args survive the generic store write path.
    #[error(transparent)]
    #[api_error(transparent)]
    StaticNat(#[from] crate::domain::static_nat::error::StaticNatConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Flow(#[from] crate::domain::flow::error::FlowRuleConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Cert(#[from] crate::domain::cert::error::CertConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Ddns(#[from] crate::domain::ddns::error::DdnsConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    DnsProviderProfile(#[from] crate::domain::dns::error::DnsProviderProfileConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    DnsRule(#[from] crate::domain::dns::error::DnsRuleConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    DstIpRule(#[from] crate::domain::flow::error::DstIpRuleConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    LanNetwork(#[from] crate::domain::lan::network::error::LanNetworkConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Dhcp(#[from] crate::domain::lan::dhcpv4::error::DhcpConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    LanIpv6(#[from] crate::domain::lan::ipv6::error::LanIPv6ConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Wifi(#[from] crate::domain::lan::wifi::error::WifiConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    EnrolledDevice(#[from] crate::domain::device::error::EnrolledDeviceConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    WanLink(#[from] crate::domain::wan::link::error::WanLinkConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    WanShaper(#[from] crate::domain::wan::shaper::error::WanShaperConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Nat(#[from] crate::domain::wan::nat::error::NatConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Iface(#[from] crate::domain::iface::error::IfaceConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Geo(#[from] crate::domain::geo::error::GeoConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    DnsRedirect(#[from] crate::domain::dns::error::DnsRedirectError),

    #[error(transparent)]
    #[api_error(transparent)]
    DnsUpstream(#[from] crate::domain::dns::error::DnsUpstreamError),

    #[error(transparent)]
    #[api_error(transparent)]
    Firewall(#[from] crate::domain::wan::firewall::error::FirewallError),

    #[error(transparent)]
    #[api_error(transparent)]
    Gateway(#[from] crate::domain::gateway::error::GatewayRuleConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Container(#[from] crate::system::container::ContainerApiError),

    #[error(transparent)]
    #[api_error(transparent)]
    Ui(#[from] crate::system::ui::UiConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    User(#[from] crate::system::auth::UserConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    SystemSetting(#[from] crate::system::auth::SystemSettingError),
}
