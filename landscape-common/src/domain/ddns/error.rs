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

    #[error("DNS provider profile '{0}' not found")]
    #[api_error(id = "ddns.provider_profile_not_found", status = 404)]
    ProviderProfileNotFound(ConfigId),

    #[error("Zone name must not be empty")]
    #[api_error(id = "ddns.empty_zone_name", status = 422)]
    EmptyZoneName,

    #[error("Zone name must not contain wildcard characters")]
    #[api_error(id = "ddns.zone_name_wildcard", status = 422)]
    ZoneNameWildcard,

    #[error("Invalid zone name '{zone_name}'")]
    #[api_error(id = "ddns.invalid_zone_name", status = 422)]
    InvalidZoneName { zone_name: String },

    #[error("Record name must not be empty")]
    #[api_error(id = "ddns.empty_record_name", status = 422)]
    EmptyRecordName,

    #[error("Invalid DDNS record name '{name}'")]
    #[api_error(id = "ddns.invalid_record_name", status = 422)]
    InvalidRecordName { name: String },

    #[error("Wildcard DDNS record '{name}' must only appear as the leading label")]
    #[api_error(id = "ddns.wildcard_not_leading_label", status = 422)]
    WildcardNotLeadingLabel { name: String },

    #[error("Invalid wildcard DDNS record '{name}'")]
    #[api_error(id = "ddns.invalid_wildcard_record", status = 422)]
    InvalidWildcardRecord { name: String },

    #[error("TTL must be greater than 0 when provided")]
    #[api_error(id = "ddns.zero_ttl", status = 422)]
    ZeroTtl,

    #[error("Max IPs per record must be greater than 0")]
    #[api_error(id = "ddns.zero_max_ips_per_record", status = 422)]
    ZeroMaxIpsPerRecord,

    #[error("At least one DDNS record is required")]
    #[api_error(id = "ddns.empty_records", status = 422)]
    EmptyRecords,

    #[error("At least one DDNS source is required")]
    #[api_error(id = "ddns.empty_sources", status = 422)]
    EmptySources,

    #[error("Duplicate DDNS source is not allowed")]
    #[api_error(id = "ddns.duplicate_source", status = 422)]
    DuplicateSource,

    #[error("Duplicate DDNS record '{record}' under zone '{zone_name}'")]
    #[api_error(id = "ddns.duplicate_record", status = 422)]
    DuplicateRecord { record: String, zone_name: String },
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
