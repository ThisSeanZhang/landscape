use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::database::repository::LandscapeDBStore;
use crate::domain::dns::rule::{DomainConfig, DomainMatchType};
use crate::domain::flow::ip_mark::IpConfig;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum GeoIpFileFormat {
    #[default]
    Dat,
    Txt,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoSiteSourceConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
    pub name: String,
    pub enable: bool,
    pub source: GeoSiteSource,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum GeoSiteSource {
    Url {
        url: String,
        next_update_at: f64,
        geo_keys: Vec<String>,
    },
    Direct {
        data: Vec<GeoSiteDirectItem>,
    },
    AdguardHome {
        url: String,
        next_update_at: f64,
        /// Cache key name for parsed domains (default: "ADGUARD")
        #[serde(default = "default_adguard_key", deserialize_with = "deserialize_adguard_key")]
        key: String,
    },
}

pub const DEFAULT_ADGUARD_KEY: &str = "ADGUARD";

/// The user-provided key is the stem, even when it already contains a suffix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdguardKey {
    Base,
    Exact,
    Wildcard,
    Regex,
    Allow,
}

impl AdguardKey {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Base => "",
            Self::Exact => "-EXACT",
            Self::Wildcard => "-WILDCARD",
            Self::Regex => "-REGEX",
            Self::Allow => "-ALLOW",
        }
    }
}

fn default_adguard_key() -> String {
    DEFAULT_ADGUARD_KEY.to_string()
}

pub fn normalize_adguard_key(key: &str) -> String {
    let key = key.trim();
    if key.is_empty() { DEFAULT_ADGUARD_KEY } else { key }.to_ascii_uppercase()
}

fn deserialize_adguard_key<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(|key| normalize_adguard_key(&key))
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoSiteDirectItem {
    pub key: String,
    pub values: Vec<GeoSiteFileConfig>,
}

impl LandscapeDBStore<Uuid> for GeoSiteSourceConfig {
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

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoDomainConfig {
    pub name: String,
    pub key: String,
    pub values: Vec<GeoSiteFileConfig>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoSiteLookupResult {
    pub key: GeoFileCacheKey,
    pub values: Vec<GeoSiteFileConfig>,
}

/// Marks a rule that excludes names from the other rules of its key.
pub const GEO_SITE_EXCEPTION_ATTRIBUTE: &str = "@@";

/// An opt-in pattern exception also applies to sibling blocking keys selected
/// in the same DNS rule. Never infer this from a GeoSite key's spelling alone.
pub const ADGUARD_SHARED_EXCEPTION: &str = "@@:adguard";

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoSiteFileConfig {
    pub match_type: DomainMatchType,
    pub value: String,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub attributes: HashSet<String>,
}

impl From<GeoSiteFileConfig> for DomainConfig {
    fn from(value: GeoSiteFileConfig) -> DomainConfig {
        DomainConfig { match_type: value.match_type, value: value.value }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoFileCacheKey {
    pub name: String,
    pub key: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoConfigKey {
    pub name: String,
    pub key: String,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub inverse: bool,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub attribute_key: Option<String>,
}

impl GeoConfigKey {
    /// Only IP consumers reject these options. GeoSite uses both, and legacy
    /// GeoIP rows must still deserialize for editing and backup export.
    pub fn validate_geo_ip(&self) -> Result<(), super::GeoConfigError> {
        if self.inverse || self.attribute_key.is_some() {
            return Err(super::GeoConfigError::IpUnsupportedKeyOptions);
        }
        Ok(())
    }

    pub fn get_file_cache_key(&self) -> GeoFileCacheKey {
        GeoFileCacheKey { name: self.name.clone(), key: self.key.clone() }
    }

    pub fn matches_file_cache_key(&self, cached: &GeoFileCacheKey) -> bool {
        self.name == cached.name && self.key.eq_ignore_ascii_case(&cached.key)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoIpSourceConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
    pub name: String,
    pub enable: bool,
    pub source: GeoIpSource,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum GeoIpSource {
    Url {
        url: String,
        next_update_at: f64,
        #[serde(default)]
        format: GeoIpFileFormat,
        #[serde(default)]
        txt_key: Option<String>,
    },
    Direct {
        data: Vec<GeoIpDirectItem>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoIpDirectItem {
    pub key: String,
    pub values: Vec<IpConfig>,
}

impl LandscapeDBStore<Uuid> for GeoIpSourceConfig {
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

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoIpConfig {
    pub name: String,
    pub key: String,
    pub values: Vec<IpConfig>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GeoIpLookupResult {
    pub key: GeoFileCacheKey,
    pub values: Vec<IpConfig>,
}

crate::impl_trivial_validatable!(GeoIpSourceConfig);

crate::impl_trivial_validatable!(GeoSiteSourceConfig);

#[cfg(test)]
mod tests {
    use crate::database::validator::ValidatableConfig;
    use crate::domain::init::InitConfig;
    use crate::error::LdApiErrorInfo;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn geoip_rejects_geosite_options_only_on_ip_rules() {
        for (options, valid) in [
            (json!({}), true),
            (json!({"inverse": false, "attribute_key": null}), true),
            (json!({"inverse": true}), false),
            (json!({"attribute_key": ""}), false),
            (json!({"attribute_key": "ads"}), false),
            (json!({"inverse": true, "attribute_key": "ads"}), false),
        ] {
            let mut key = json!({"t": "geo_key", "name": "test", "key": "CN"});
            key.as_object_mut().unwrap().extend(options.as_object().unwrap().clone());
            let source = json!([{"t": "geo_key", "name": "test", "key": "US"}, key]);
            let cfg: InitConfig = serde_json::from_value(json!({
                "firewall_blacklists": [{"enable": true, "remark": "", "source": source}],
                "dst_ip_mark": [{"enable": false, "index": 1, "remark": "", "source": source}],
                "dns_rules": [{
                    "name": "test", "index": 1, "enable": true,
                    "upstream_id": Uuid::nil(), "source": source
                }],
                "dns_redirects": [{
                    "enable": true, "remark": "", "match_rules": source,
                    "result_info": [], "apply_flows": []
                }]
            }))
            .unwrap();
            for result in [cfg.firewall_blacklists[0].validate(), cfg.dst_ip_mark[0].validate()] {
                if valid {
                    result.unwrap();
                } else {
                    let err = result.unwrap_err();
                    assert_eq!(err.error_id(), "geo_ip.unsupported_key_options");
                    assert_eq!(err.http_status_code(), 400);
                }
            }
            cfg.dns_rules[0].validate().unwrap();
            cfg.dns_redirects[0].validate().unwrap();
        }
    }
}
