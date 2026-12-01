use landscape_macro::LdApiError;

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum ServiceConfigError {
    #[error("{service_name} service config not found")]
    #[api_error(id = "service.config_not_found", status = 404)]
    NotFound { service_name: &'static str },

    #[error(
        "Service '{service_name}' cannot be configured on interface '{iface_name}': zone mismatch"
    )]
    #[api_error(id = "service.zone_mismatch", status = 422)]
    ZoneMismatch { service_name: crate::service::zone::ServiceKind, iface_name: String },

    #[error("Interface '{iface_name}' not found")]
    #[api_error(id = "service.iface_not_found", status = 404)]
    IfaceNotFound { iface_name: String },

    #[error("Invalid service config: {reason}")]
    #[api_error(id = "service.invalid_config", status = 422)]
    InvalidConfig { reason: String },

    /// Validation could not complete (e.g. a cross-domain read failed);
    /// the detailed reason is logged at the call site via [`Self::internal`],
    /// never stored or shown to the frontend.
    #[error("Config validation failed with an internal error")]
    #[api_error(id = "internal.error", status = 500)]
    Internal,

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
    Dhcp(#[from] crate::domain::lan::dhcpv4::error::DhcpConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    EnrolledDevice(#[from] crate::domain::device::error::EnrolledDeviceConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    WanLink(#[from] crate::domain::wan::link::error::WanLinkConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    Nat(#[from] crate::domain::wan::nat::error::NatServiceError),

    #[error(transparent)]
    #[api_error(transparent)]
    Iface(#[from] crate::domain::iface::error::IfaceConfigError),
}

impl ServiceConfigError {
    /// Log the internal reason with caller location server-side and return the
    /// unit [`Self::Internal`] variant.
    #[track_caller]
    pub fn internal(reason: impl std::fmt::Display) -> Self {
        let caller = std::panic::Location::caller();
        tracing::error!(caller = %caller, "validation internal error: {reason}");
        Self::Internal
    }
}
