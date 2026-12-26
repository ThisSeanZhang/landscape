use hickory_proto::op::ResponseCode;
use landscape_macro::LdApiError;

use crate::database::error::DbError;
use crate::database::{ConfigId, FlowId};

/// Pure DNS configuration/request error.
///
/// This type carries no runtime or storage dependency, so it can be aggregated
/// into the shared config error without creating a type cycle through `DbError`.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsConfigError {
    #[error("DoH port {port} is reserved for DNS/UDP and DNS/TCP")]
    #[api_error(id = "dns_service.doh_port_conflict", status = 422)]
    DohPortConflict { port: u16 },

    #[error("Invalid domain name '{domain}'")]
    #[api_error(id = "dns_domain.invalid", status = 400)]
    Invalid { domain: String },

    #[error("DNS flow '{0}' not found")]
    #[api_error(id = "dns_check.flow_not_found", status = 404)]
    FlowNotFound(FlowId),
}

/// DNS runtime/operation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsServiceError {
    #[error("DNS cache refresh requires a matched upstream rule for '{0}'")]
    #[api_error(id = "dns_check.refresh_requires_rule", status = 409)]
    RefreshRequiresRule(String),

    #[error("DNS cache refresh is not available for redirected domain '{0}'")]
    #[api_error(id = "dns_check.refresh_redirected", status = 409)]
    RefreshRedirected(String),

    #[error("DNS cache refresh failed for '{0}'")]
    #[api_error(id = "dns_check.refresh_failed", status = 502)]
    RefreshFailed(String),

    #[error("DNS Protocol error: {0}")]
    #[api_error(id = "dns_service.protocol", status = 502)]
    Protocol(ResponseCode),

    #[error("Upstream timeout")]
    #[api_error(id = "dns_service.timeout", status = 504)]
    Timeout,

    #[error("DNS service internal error")]
    #[api_error(id = "dns_service.internal", status = 500)]
    Internal,

    #[error("DNS service I/O error")]
    #[api_error(id = "dns_service.io", status = 500)]
    Io(#[from] std::io::Error),

    #[error("DNS cache error")]
    #[api_error(id = "dns_service.cache", status = 500)]
    Cache,

    #[error("Failed to load DNS runtime configuration")]
    #[api_error(id = "dns_service.config_source", status = 500)]
    ConfigSource,
}

pub type DnsResult<T> = Result<T, DnsServiceError>;

/// Application-layer DNS error for operations that can fail on both config and
/// runtime concerns (e.g. cache refresh validates the request then runs).
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] DnsConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] DnsServiceError),
}

/// Pure DNS provider profile configuration/validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsProviderProfileConfigError {
    #[error("DNS provider profile name must not be empty")]
    #[api_error(id = "dns_provider_profile.empty_name", status = 422)]
    EmptyName,

    #[error("ddns_default_ttl must be greater than 0 when provided")]
    #[api_error(id = "dns_provider_profile.zero_default_ttl", status = 422)]
    ZeroDefaultTtl,

    #[error("DNS provider profile name '{0}' already exists")]
    #[api_error(id = "dns_provider_profile.name_conflict", status = 409)]
    NameConflict(String),

    #[error("Manual DNS provider cannot be used as a reusable DNS provider profile")]
    #[api_error(id = "dns_provider_profile.manual_not_allowed", status = 422)]
    ManualNotAllowed,

    #[error("DNS provider profile is still used by DDNS jobs: {0}")]
    #[api_error(id = "dns_provider_profile.in_use_by_ddns", status = 409)]
    InUseByDdns(String),

    #[error("DNS provider profile is still used by certificates: {0}")]
    #[api_error(id = "dns_provider_profile.in_use_by_certs", status = 409)]
    InUseByCerts(String),
}

/// DNS provider profile runtime/external validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsProviderProfileServiceError {
    #[error("Provider credential validation failed: {0}")]
    #[api_error(id = "dns_provider_profile.credential_error", status = 422)]
    CredentialError(String),
}

/// Application-layer DNS provider profile error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsProviderProfileError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] DnsProviderProfileConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] DnsProviderProfileServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsRedirectError {
    #[error("DNS redirect rule '{0}' not found")]
    #[api_error(id = "dns_redirect.not_found", status = 404)]
    NotFound(ConfigId),
}

/// Pure DNS rule configuration error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsRuleConfigError {
    #[error("DNS rule '{0}' not found")]
    #[api_error(id = "dns_rule.not_found", status = 404)]
    NotFound(ConfigId),
    #[error(
        "DNS rule '{0}' cannot be moved to another flow; delete it and create a new rule in the target flow instead"
    )]
    #[api_error(id = "dns_rule.cannot_change_flow", status = 400)]
    CannotChangeFlow(ConfigId),
    #[error("DNS rule priority {index} is already in use in flow {flow_id}")]
    #[api_error(id = "dns_rule.index_conflict", status = 409)]
    IndexConflict { flow_id: FlowId, index: u32 },
}

/// Application-layer DNS rule error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsRuleError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] DnsRuleConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DnsUpstreamError {
    #[error("DNS upstream config '{0}' not found")]
    #[api_error(id = "dns_upstream.not_found", status = 404)]
    NotFound(ConfigId),
}
