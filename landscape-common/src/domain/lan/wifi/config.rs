use serde::{Deserialize, Serialize};

use super::error::WifiConfigError;
use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::domain::iface::zone::{ServiceKind, ZoneAwareConfig, ZoneRequirement};
use crate::service::manager::ServiceKeyProvider;
use crate::utils::time::get_f64_timestamp;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WifiServiceConfig {
    pub iface_name: String,
    pub enable: bool,
    pub config: String,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl ServiceKeyProvider for WifiServiceConfig {
    fn service_key(&self) -> String {
        self.iface_name.clone()
    }
}

impl LandscapeDBStore<String> for WifiServiceConfig {
    fn get_id(&self) -> String {
        self.iface_name.clone()
    }
    fn get_update_at(&self) -> f64 {
        self.update_at
    }
    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl crate::database::validator::ValidatableConfig for WifiServiceConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.enable && self.config.trim().is_empty() {
            return Err(WifiConfigError::EmptyConfig.into());
        }
        if self.config.len() > 8192 {
            return Err(WifiConfigError::ConfigTooLong { len: self.config.len(), max: 8192 }.into());
        }
        Ok(())
    }
}

impl ZoneAwareConfig for WifiServiceConfig {
    fn iface_name(&self) -> &str {
        &self.iface_name
    }
    fn zone_requirement() -> ZoneRequirement {
        ZoneRequirement::LanOrUndefined
    }
    fn service_kind() -> ServiceKind {
        ServiceKind::WiFi
    }
}
