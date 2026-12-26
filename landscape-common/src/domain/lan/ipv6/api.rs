use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::config::ra_flag_default;
use super::{
    Dhcpv6ServerConfig, Ipv6ServiceMode, LanIpv6Config, LanIpv6ServiceConfig, LanPrefixGroupConfig,
    NaPrefixConfig, PdPrefixRangeConfig, PrefixParentSource, RaPrefixConfig, RouterFlags,
};
use crate::utils::time::get_f64_timestamp;

fn default_lifetime() -> u32 {
    300
}

/// API view of [`PrefixParentSource`]: the `depend_iface` mirror is
/// server-internal (DB write-back for downgraded binaries) and never
/// crosses the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ApiPrefixParentSource {
    Static {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        base_prefix: Ipv6Addr,
        parent_prefix_len: u8,
    },
    Pd {
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        link_id: Uuid,
        #[serde(alias = "planned_parent_prefix_len")]
        expected_pd_len_snapshot: u8,
    },
}

impl From<PrefixParentSource> for ApiPrefixParentSource {
    fn from(value: PrefixParentSource) -> Self {
        match value {
            PrefixParentSource::Static { base_prefix, parent_prefix_len } => {
                ApiPrefixParentSource::Static { base_prefix, parent_prefix_len }
            }
            PrefixParentSource::Pd { link_id, expected_pd_len_snapshot, .. } => {
                ApiPrefixParentSource::Pd { link_id, expected_pd_len_snapshot }
            }
        }
    }
}

impl From<ApiPrefixParentSource> for PrefixParentSource {
    fn from(value: ApiPrefixParentSource) -> Self {
        match value {
            ApiPrefixParentSource::Static { base_prefix, parent_prefix_len } => {
                PrefixParentSource::Static { base_prefix, parent_prefix_len }
            }
            ApiPrefixParentSource::Pd { link_id, expected_pd_len_snapshot } => {
                PrefixParentSource::Pd {
                    link_id,
                    depend_iface: String::new(),
                    expected_pd_len_snapshot,
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiLanPrefixGroupConfig {
    pub group_id: String,
    pub parent: ApiPrefixParentSource,
    #[serde(default)]
    pub ra: Option<RaPrefixConfig>,
    #[serde(default)]
    pub na: Option<NaPrefixConfig>,
    #[serde(default)]
    pub pd: Option<PdPrefixRangeConfig>,
}

impl From<LanPrefixGroupConfig> for ApiLanPrefixGroupConfig {
    fn from(value: LanPrefixGroupConfig) -> Self {
        Self {
            group_id: value.group_id,
            parent: value.parent.into(),
            ra: value.ra,
            na: value.na,
            pd: value.pd,
        }
    }
}

impl From<ApiLanPrefixGroupConfig> for LanPrefixGroupConfig {
    fn from(value: ApiLanPrefixGroupConfig) -> Self {
        Self {
            group_id: value.group_id,
            parent: value.parent.into(),
            ra: value.ra,
            na: value.na,
            pd: value.pd,
        }
    }
}

/// API view of [`LanIpv6Config`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiLanIpv6Config {
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub mode: Ipv6ServiceMode,
    #[serde(default = "default_lifetime")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub ad_interval: u32,
    #[serde(default = "default_lifetime")]
    #[cfg_attr(feature = "openapi", schema(minimum = 60, maximum = 65535))]
    pub lifetime: u32,
    #[serde(default = "ra_flag_default")]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub ra_flag: RouterFlags,
    #[serde(default)]
    pub prefix_groups: Vec<ApiLanPrefixGroupConfig>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub dhcpv6: Option<Dhcpv6ServerConfig>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub rdnss_link_local_only: bool,
}

impl From<LanIpv6Config> for ApiLanIpv6Config {
    fn from(value: LanIpv6Config) -> Self {
        Self {
            mode: value.mode,
            ad_interval: value.ad_interval,
            lifetime: value.lifetime,
            ra_flag: value.ra_flag,
            prefix_groups: value.prefix_groups.into_iter().map(Into::into).collect(),
            dhcpv6: value.dhcpv6,
            rdnss_link_local_only: value.rdnss_link_local_only,
        }
    }
}

impl From<ApiLanIpv6Config> for LanIpv6Config {
    fn from(value: ApiLanIpv6Config) -> Self {
        Self {
            mode: value.mode,
            ad_interval: value.ad_interval,
            lifetime: value.lifetime,
            ra_flag: value.ra_flag,
            prefix_groups: value.prefix_groups.into_iter().map(Into::into).collect(),
            dhcpv6: value.dhcpv6,
            rdnss_link_local_only: value.rdnss_link_local_only,
        }
    }
}

/// API view of [`LanIpv6ServiceConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApiLanIpv6ServiceConfig {
    pub lan_network_id: Uuid,
    pub enable: bool,
    pub config: ApiLanIpv6Config,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl From<LanIpv6ServiceConfig> for ApiLanIpv6ServiceConfig {
    fn from(value: LanIpv6ServiceConfig) -> Self {
        Self {
            lan_network_id: value.lan_network_id,
            enable: value.enable,
            config: value.config.into(),
            update_at: value.update_at,
        }
    }
}

impl From<ApiLanIpv6ServiceConfig> for LanIpv6ServiceConfig {
    fn from(value: ApiLanIpv6ServiceConfig) -> Self {
        Self {
            lan_network_id: value.lan_network_id,
            enable: value.enable,
            config: value.config.into(),
            update_at: value.update_at,
        }
    }
}
