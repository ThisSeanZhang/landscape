use landscape_macro::LdApiError;

use crate::database::ConfigId;
use crate::database::error::DbError;

/// Pure DDNS configuration/request error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DdnsConfigError {
    #[error("DDNS job '{0}' not found")]
    #[api_error(id = "ddns.job_not_found", status = 404)]
    JobNotFound(ConfigId),

    #[error("Invalid DDNS job config: {0}")]
    #[api_error(id = "ddns.invalid_config", status = 422)]
    InvalidConfig(String),

    #[error("DNS provider profile '{0}' not found")]
    #[api_error(id = "ddns.provider_profile_not_found", status = 404)]
    ProviderProfileNotFound(ConfigId),
}

/// DDNS runtime/service error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DdnsServiceError {
    #[error("DDNS job '{0}' sync task is already running; cancel it first")]
    #[api_error(id = "ddns.task_in_progress", status = 409)]
    TaskInProgress(ConfigId),

    #[error("DNS provider is not available: {0}")]
    #[api_error(id = "ddns.provider_unavailable", status = 502)]
    ProviderUnavailable(String),

    #[error("Cannot access DNS zone: {0}")]
    #[api_error(id = "ddns.zone_access_denied", status = 422)]
    ZoneAccessDenied(String),
}

/// Application-layer DDNS error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DdnsError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] DdnsConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] DdnsServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
