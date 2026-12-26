pub mod error;
mod file;
pub use error::ConfigUpdateError;
pub use file::config_toml_diagnostic;
pub mod loader;
pub mod runtime;
pub use runtime::RuntimeConfigSource;

pub use crate::system::auth::{AuthRuntimeConfig, ChangePasswordRequest, LandscapeAuthConfig};
pub use crate::system::dns::{
    CacheRuntimeConfig, DohRuntimeConfig, GetDnsCacheConfigResponse, GetDohConfigResponse,
    LandscapeDnsCacheConfig, LandscapeDnsConfig, LandscapeDohConfig, UpdateDnsCacheConfigRequest,
    UpdateDohConfigRequest,
};
pub use crate::system::gateway::{
    GatewayRuntimeConfig, GetGatewayConfigResponse, LandscapeGatewayConfig,
    UpdateGatewayConfigRequest,
};
pub use crate::system::lan_hostname::{
    GetLanHostnameConfigResponse, LanHostnameError, LanHostnameRuntimeConfig,
    LandscapeLanHostnameConfig, UpdateLanHostnameConfigRequest,
};
pub use crate::system::log::{LandscapeLogConfig, LogRuntimeConfig};
pub use crate::system::metric::{
    ConnectMetricConfig, ConnectMetricRuntimeConfig, DnsMetricConfig, DnsMetricRuntimeConfig,
    GetConnectMetricConfigResponse, GetDnsMetricConfigResponse, LandscapeMetricConfig,
    MetricStoreBackend, MetricStoreConfig, MetricStoreRuntimeConfig,
    UpdateConnectMetricConfigRequest, UpdateDnsMetricConfigRequest,
};
pub use crate::system::metric::{
    GetSelfMonitorConfigResponse, LandscapeSelfMonitorConfig, SelfMonitorRuntimeConfig,
    UpdateSelfMonitorConfigRequest,
};
pub use crate::system::store::{LandscapeStoreConfig, StoreRuntimeConfig};
pub use crate::system::time::{
    GetTimeConfigResponse, LandscapeTimeConfig, TimeRuntimeConfig, UpdateTimeConfigRequest,
};
pub use crate::system::ui::{
    GetUiConfigResponse, LandscapeThemeStyleConfig, LandscapeUiConfig, UpdateUiConfigRequest,
};
pub use crate::system::web::{LandscapeWebConfig, WebRuntimeConfig};

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(remote = "Self")]
pub struct LandscapeConfig {
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub auth: LandscapeAuthConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub web: LandscapeWebConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub log: LandscapeLogConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub store: LandscapeStoreConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub metric: LandscapeMetricConfig,
    #[serde(default)]
    pub self_monitor: LandscapeSelfMonitorConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub dns: LandscapeDnsConfig,
    #[serde(default, alias = "hostname_registry")]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub lan_hostname: LandscapeLanHostnameConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub ui: LandscapeUiConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub time: LandscapeTimeConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub gateway: LandscapeGatewayConfig,
}

impl LandscapeConfig {
    /// A backup must be valid without the repairs used for an existing local config.
    pub fn validate_for_import(&self) -> Result<(), crate::domain::init::InitConfigError> {
        fn check(
            path: &str,
            section: &impl RuntimeConfigSource,
        ) -> Result<(), crate::domain::init::InitConfigError> {
            section.validate().map_err(|error| crate::domain::init::InitConfigError::Invalid {
                reason: format!("config.{path}: {error}"),
            })
        }

        if let Some(user) = &self.auth.admin_user
            && crate::system::auth::password::validate_username(user).is_err()
        {
            return Err(crate::domain::init::InitConfigError::Invalid {
                reason: "config.auth.admin_user: invalid username".to_string(),
            });
        }

        check("metric.connect", &self.metric.connect)?;
        check("metric.dns", &self.metric.dns)?;
        check("self_monitor", &self.self_monitor)?;
        check("dns.cache", &self.dns.cache)?;
        check("dns.doh", &self.dns.doh)?;
        check("lan_hostname", &self.lan_hostname)?;
        check("time", &self.time)?;
        check("gateway", &self.gateway)?;
        Ok(())
    }
}

impl Serialize for LandscapeConfig {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, s)
    }
}
impl<'de> Deserialize<'de> for LandscapeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut file = Self::deserialize(d)?;
        file.self_monitor.history_enabled =
            file.self_monitor.history_enabled.or(file.metric.legacy_history_enabled.take());
        Ok(file)
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub home_path: PathBuf,
    pub file_config: LandscapeConfig,
    pub auth: AuthRuntimeConfig,
    pub log: LogRuntimeConfig,
    pub web: WebRuntimeConfig,
    pub store: StoreRuntimeConfig,
    pub metric_connect: ConnectMetricRuntimeConfig,
    pub metric_dns: DnsMetricRuntimeConfig,
    pub self_monitor: SelfMonitorRuntimeConfig,
    pub dns_cache: CacheRuntimeConfig,
    pub doh: DohRuntimeConfig,
    pub lan_hostname: LanHostnameRuntimeConfig,
    pub ui: LandscapeUiConfig,
    pub time: TimeRuntimeConfig,
    pub gateway: GatewayRuntimeConfig,
    pub auto: bool,
}

impl RuntimeConfig {
    pub fn to_string_summary(&self) -> String {
        let address_http_str = match self.web.address {
            std::net::IpAddr::V4(addr) => format!("{}:{}", addr, self.web.port),
            std::net::IpAddr::V6(addr) => format!("[{}]:{}", addr, self.web.port),
        };
        let address_https_str = match self.web.address {
            std::net::IpAddr::V4(addr) => format!("{}:{}", addr, self.web.https_port),
            std::net::IpAddr::V6(addr) => format!("[{}]:{}", addr, self.web.https_port),
        };
        let auth_summary = if self.auth.admin_pass_overridden {
            if self.auth.admin_user_overridden {
                format!(
                    "Admin User: {}\nAdmin Pass: ****** (startup override)\nAllow Web Init: {}",
                    self.auth.admin_user, self.auth.allow_web_init
                )
            } else {
                format!(
                    "Admin User: <resolved from database or default>\nAdmin Pass: ****** (startup override)\nAllow Web Init: {}",
                    self.auth.allow_web_init
                )
            }
        } else {
            format!("Auth Store: SQLite\nAllow Web Init: {}", self.auth.allow_web_init)
        };
        format!(
            "\n\
         Landscape Home Path: {}\n\
         \n\
         [Auth]\n\
         {}\n\
         \n\
         [Log]\n\
         Log Path: {}\n\
         Debug: {}\n\
         Log Output In Terminal: {}\n\
         Max Log Files: {}\n\
         \n\
         [Web]\n\
         Web Root Path: {}\n\
         Listen HTTP on: http://{}\n\
         Listen HTTPS on: https://{}\n\
         \n\
         [Store]\n\
         Database Connect: {}\n\
         \n\
         [Metric]\n\
         Connect: {:?}\n\
         DNS: {:?}\n\
         Self-monitor: {:?}\n\
          [Time]\n\
          Enabled: {}\n\
          NTP Server Enabled: {}\n\
          NTP Servers: {}\n\
          Sync Interval: {}s\n\
          Timeout: {}s\n\
          Step Threshold: {}ms\n\
          Samples Per Server: {}\n",
            self.home_path.display(),
            auth_summary,
            self.log.log_path.display(),
            self.log.debug,
            self.log.log_output_in_terminal,
            self.log.max_log_files,
            self.web.web_root.display(),
            address_http_str,
            address_https_str,
            self.store.database_path,
            self.metric_connect,
            self.metric_dns,
            self.self_monitor,
            self.time.enabled,
            self.time.server_enabled,
            self.time.servers.join(", "),
            self.time.sync_interval_secs,
            self.time.timeout_secs,
            self.time.step_threshold_ms,
            self.time.samples_per_server,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::web::WebCommArgs;

    #[test]
    fn to_string_summary_redacts_admin_pass() {
        let temp_dir = tempfile::tempdir().unwrap();
        let args = WebCommArgs {
            config_dir: Some(temp_dir.path().to_path_buf()),
            admin_user: Some("root".to_string()),
            admin_pass: Some("super-secret-passphrase".to_string()),
            ..Default::default()
        };
        let config = RuntimeConfig::new(args);

        let summary = config.to_string_summary();

        assert!(!summary.contains("super-secret-passphrase"));
        assert!(summary.contains("Admin Pass: ******"));
        assert!(summary.contains("Admin User: root"));
    }
}
