use landscape_macro::LdApiError;

use crate::database::ConfigId;
use crate::database::error::DbError;

/// Pure Geo configuration/request error.
///
/// Covers request validation, not-found lookups and uploaded-file contents.
/// Carries no runtime or storage dependency so it can be aggregated into
/// shared config errors without a type cycle through `DbError`.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum GeoConfigError {
    #[error("Geo site '{0}' not found")]
    #[api_error(id = "geo_site.not_found", status = 404)]
    SiteNotFound(ConfigId),

    #[error("Geo site config '{0}' not found")]
    #[api_error(id = "geo_site.config_not_found", status = 404)]
    SiteConfigNotFound(String),

    #[error("Geo site cache key '{0}' not found")]
    #[api_error(id = "geo_site.cache_not_found", status = 404)]
    SiteCacheNotFound(String),

    #[error("Geo site file not found in upload")]
    #[api_error(id = "geo_site.file_not_found", status = 400)]
    SiteFileNotFound,

    #[error("Geo site file read error")]
    #[api_error(id = "geo_site.file_read_error", status = 400)]
    SiteFileReadError,

    #[error("Geo site DAT decode error")]
    #[api_error(id = "geo_site.dat_decode_error", status = 400)]
    SiteDatDecodeError,

    #[error("Geo raw source file not found, refresh the source first")]
    #[api_error(id = "geo.raw_dat_missing", status = 404)]
    RawDatMissing,

    #[error("invalid GeoSite lookup domain '{0}'")]
    #[api_error(id = "geo_site.invalid_lookup_domain", status = 400)]
    SiteInvalidLookupDomain(String),

    #[error("Geo IP '{0}' not found")]
    #[api_error(id = "geo_ip.not_found", status = 404)]
    IpNotFound(ConfigId),

    #[error("GeoIP keys do not support inverse=true or a non-null attribute_key")]
    #[api_error(id = "geo_ip.unsupported_key_options", status = 400)]
    IpUnsupportedKeyOptions,

    #[error("Geo IP cache key '{0}' not found")]
    #[api_error(id = "geo_ip.cache_not_found", status = 404)]
    IpCacheNotFound(String),

    #[error("Geo IP file not found in upload")]
    #[api_error(id = "geo_ip.file_not_found", status = 400)]
    IpFileNotFound,

    #[error("Geo IP file read error")]
    #[api_error(id = "geo_ip.file_read_error", status = 400)]
    IpFileReadError,

    #[error("Geo IP config '{0}' not found")]
    #[api_error(id = "geo_ip.config_not_found", status = 404)]
    IpConfigNotFound(String),

    #[error("Geo IP DAT decode error")]
    #[api_error(id = "geo_ip.dat_decode_error", status = 400)]
    IpDatDecodeError,

    #[error("Geo IP TXT file contains no valid CIDR entries")]
    #[api_error(id = "geo_ip.no_valid_cidr", status = 400)]
    IpNoValidCidrFound,

    #[error("invalid GeoIP lookup address '{0}'")]
    #[api_error(id = "geo_ip.invalid_lookup_address", status = 400)]
    IpInvalidLookupAddress(String),
}

/// Geo runtime/service error.
///
/// Covers background task lifecycle, raw-file I/O, source downloads and cache
/// storage operations.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum GeoServiceError {
    #[error("Geo raw dat not found, background download started")]
    #[api_error(id = "geo.raw_dat_not_ready", status = 404)]
    RawDatNotReady,

    #[error("Geo raw dat download already running")]
    #[api_error(id = "geo.raw_dat_download_running", status = 409)]
    RawDatDownloadRunning,

    #[error("A geo task is already running for this source")]
    #[api_error(id = "geo.task_already_running", status = 409)]
    TaskAlreadyRunning,

    #[error("Geo task cancelled")]
    #[api_error(id = "geo.task_cancelled", status = 409)]
    TaskCancelled,

    #[error("Failed to read Geo source file")]
    #[api_error(id = "geo.raw_dat_read_failed", status = 500)]
    RawDatReadFailed,

    #[error("Geo IP source request failed: {0}")]
    #[api_error(id = "geo_ip.source_request_failed", status = 502)]
    IpSourceRequestFailed(String),
}

impl GeoServiceError {
    /// Log the read/snapshot failure with caller location server-side and return
    /// the unit [`Self::RawDatReadFailed`] variant.
    #[track_caller]
    pub fn raw_dat_read_failed(reason: impl std::fmt::Display) -> Self {
        let caller = std::panic::Location::caller();
        tracing::error!(caller = %caller, "geo raw dat read failed: {reason}");
        Self::RawDatReadFailed
    }
}

/// Application-layer Geo error: config, runtime and storage failures.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum GeoError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] GeoConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] GeoServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
