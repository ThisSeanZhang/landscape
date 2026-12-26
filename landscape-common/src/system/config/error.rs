use landscape_macro::LdApiError;

/// Errors from validating and persisting an online system configuration update.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum ConfigUpdateError {
    #[error(transparent)]
    #[api_error(transparent)]
    Auth(#[from] crate::system::auth::AuthError),
    #[error(transparent)]
    #[api_error(transparent)]
    Password(#[from] crate::system::auth::PasswordChangeError),
    #[error(transparent)]
    #[api_error(transparent)]
    Dns(#[from] crate::domain::dns::error::DnsConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Metric(#[from] crate::system::metric::MetricError),
    #[error(transparent)]
    #[api_error(transparent)]
    LanHostname(#[from] crate::system::lan_hostname::LanHostnameError),
    #[error(transparent)]
    #[api_error(transparent)]
    Time(#[from] crate::system::time::TimeSyncError),
    #[error(transparent)]
    #[api_error(transparent)]
    SelfMonitor(#[from] crate::system::metric::self_monitor::SelfMonitorConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Storage(#[from] crate::database::error::DbError),
    #[error(transparent)]
    #[api_error(transparent)]
    Gateway(#[from] crate::system::gateway::error::GatewayConfigError),
}
