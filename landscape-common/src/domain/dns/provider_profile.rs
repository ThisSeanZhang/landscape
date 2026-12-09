use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::repository::LandscapeDBStore;
use crate::domain::cert::order::DnsProviderConfig;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

pub use super::error::{
    DnsProviderProfileConfigError, DnsProviderProfileError, DnsProviderProfileServiceError,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DnsProviderProfile {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub provider_config: DnsProviderConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub remark: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub ddns_default_ttl: Option<u32>,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl DnsProviderProfile {
    /// Preferred TTL (seconds) for DNS records created by this profile, covering
    /// both DDNS records and ACME DNS challenge records. Returns `None` to let the
    /// provider fall back to its own default.
    pub fn default_record_ttl(&self) -> Option<u32> {
        self.ddns_default_ttl
    }

    pub fn validate_pure(&self) -> Result<(), DnsProviderProfileConfigError> {
        if matches!(self.provider_config, DnsProviderConfig::Manual) {
            return Err(DnsProviderProfileConfigError::ManualNotAllowed);
        }
        if self.name.trim().is_empty() {
            return Err(DnsProviderProfileConfigError::EmptyName);
        }
        if matches!(self.ddns_default_ttl, Some(0)) {
            return Err(DnsProviderProfileConfigError::ZeroDefaultTtl);
        }
        Ok(())
    }
}

pub use super::api::{DnsProviderCredentialCheckRequest, DnsProviderCredentialCheckResult};

impl LandscapeDBStore<Uuid> for DnsProviderProfile {
    fn get_id(&self) -> Uuid {
        self.id
    }

    fn get_update_at(&self) -> f64 {
        self.update_at
    }

    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl crate::database::validator::ValidatableConfig for DnsProviderProfile {
    fn validate(&self) -> Result<(), crate::database::ServiceConfigError> {
        DnsProviderProfile::validate_pure(self).map_err(Into::into)
    }
}
