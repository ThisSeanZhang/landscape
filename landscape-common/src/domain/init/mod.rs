use serde::{Deserialize, Serialize};

pub mod error;

pub use error::InitConfigError;

use crate::domain::cert::account::CertAccountConfig;
use crate::domain::cert::order::CertConfig;
use crate::domain::ddns::DdnsJob;
use crate::domain::device::{DeviceTag, EnrolledDevice};
use crate::domain::dns::config::DnsUpstreamConfig;
use crate::domain::dns::provider_profile::DnsProviderProfile;
use crate::domain::dns::redirect::DNSRedirectRule;
use crate::domain::dns::rule::DNSRuleConfig;
use crate::domain::flow::config::FlowConfig;
use crate::domain::flow::ip_mark::WanIpRuleConfig;
use crate::domain::flow::service::FlowWanServiceConfig;
use crate::domain::gateway::HttpUpstreamRuleConfig;
use crate::domain::geo::{GeoIpSourceConfig, GeoSiteSourceConfig};
use crate::domain::iface::NetworkIfaceConfig;
use crate::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
use crate::domain::lan::ipv6::LanIPv6ServiceConfigV2;
use crate::domain::lan::network::{LanNetworkConfig, LanNetworkMemberConfig, OrphanLanService};
use crate::domain::lan::route::StaticRouteConfig;
use crate::domain::lan::wifi::WifiServiceConfig;
use crate::domain::static_nat::config4::StaticNatMappingV4Config;
use crate::domain::static_nat::config6::StaticNatMappingV6Config;
use crate::domain::wan::firewall::FirewallRuleConfig;
use crate::domain::wan::firewall::blacklist::FirewallBlacklistConfig;
use crate::domain::wan::link::WanLinkConfig;
use crate::domain::wan::route::RouteWanServiceConfig;
use crate::domain::wan::shaper::WanLinkShaperConfig;
use crate::system::auth::{SystemSetting, UserAccount};
use crate::system::config::LandscapeConfig;
use crate::system::container::{Container, ContainerNetwork, ContainerRegistry};

/// Boot/import config snapshot.
///
/// Only configs exported by the current version are accepted; no
/// cross-version compatibility. File imports also check for unknown fields
/// before applying defaults and persisting the normalized snapshot.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct InitConfig {
    pub version: String,
    pub config: LandscapeConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserAccount>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub system_settings: Vec<SystemSetting>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<NetworkIfaceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lan_networks: Vec<LanNetworkConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lan_network_members: Vec<LanNetworkMemberConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub orphan_lan_services: Vec<OrphanLanService>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub marks: Vec<FlowWanServiceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty", with = "portal_profiles_toml")]
    pub portal_profiles: Vec<crate::domain::wan::link::PortalProfile>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wan_links: Vec<WanLinkConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wan_link_shapers: Vec<WanLinkShaperConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flow_rules: Vec<FlowConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_rules: Vec<DNSRuleConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dst_ip_mark: Vec<WanIpRuleConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lan_ipv6s: Vec<LanIPv6ServiceConfigV2>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub firewall_rules: Vec<FirewallRuleConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub firewall_blacklists: Vec<FirewallBlacklistConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wifi_configs: Vec<WifiServiceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dhcpv4_services: Vec<DHCPv4ServiceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub geo_ips: Vec<GeoIpSourceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub geo_sites: Vec<GeoSiteSourceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub static_routes: Vec<StaticRouteConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub route_wans: Vec<RouteWanServiceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub static_nat_mappings_v4: Vec<StaticNatMappingV4Config>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub static_nat_mappings_v6: Vec<StaticNatMappingV6Config>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_redirects: Vec<DNSRedirectRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_upstream_configs: Vec<DnsUpstreamConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub device_tags: Vec<DeviceTag>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enrolled_devices: Vec<EnrolledDevice>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cert_accounts: Vec<CertAccountConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<CertConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gateway_rules: Vec<HttpUpstreamRuleConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ddns_jobs: Vec<DdnsJob>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_provider_profiles: Vec<DnsProviderProfile>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub container_networks: Vec<ContainerNetwork>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub container_registries: Vec<ContainerRegistry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<Container>,
}

/// Serialize `PortalProfile::config` as a JSON string inside TOML backups so
/// arbitrary JSON values (including `null` inside JSON bodies or `json_eq` rules)
/// round-trip losslessly without hitting TOML's lack of a null type.
mod portal_profiles_toml {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
    use uuid::Uuid;

    use crate::domain::wan::link::{PortalProfile, PortalProfileConfig};
    use crate::utils::{id::gen_database_uuid, time::get_f64_timestamp};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PortalProfileToml {
        #[serde(default = "gen_database_uuid")]
        id: Uuid,
        name: String,
        #[serde(default)]
        remark: Option<String>,
        #[serde(default = "get_f64_timestamp")]
        update_at: f64,
        config_json: String,
    }

    pub fn serialize<S>(profiles: &[PortalProfile], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded: Vec<PortalProfileToml> = profiles
            .iter()
            .map(|p| {
                let config_json =
                    serde_json::to_string(&p.config).map_err(serde::ser::Error::custom)?;
                Ok(PortalProfileToml {
                    id: p.id,
                    name: p.name.clone(),
                    remark: p.remark.clone(),
                    update_at: p.update_at,
                    config_json,
                })
            })
            .collect::<Result<_, _>>()?;
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<PortalProfile>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let items = Vec::<PortalProfileToml>::deserialize(deserializer)?;
        items
            .into_iter()
            .map(|item| {
                let config: PortalProfileConfig =
                    serde_json::from_str(&item.config_json).map_err(D::Error::custom)?;
                Ok(PortalProfile {
                    id: item.id,
                    name: item.name,
                    remark: item.remark,
                    update_at: item.update_at,
                    config,
                    expected_linked_wan_ids: None,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::InitConfig;
    use crate::VERSION;

    #[test]
    fn deserialize_init_config_version() {
        let config: InitConfig = toml::from_str(&format!(
            r#"
                version = "{VERSION}"
            "#
        ))
        .unwrap();

        assert_eq!(config.version, VERSION);
    }

    #[test]
    fn deserialize_legacy_init_config_defaults_empty_version() {
        let config: InitConfig = toml::from_str("").unwrap();

        assert_eq!(config.version, "");
    }

    #[test]
    fn deserialize_v2_lan_ipv6s_without_conversion() {
        let config: InitConfig = toml::from_str(
            r#"
                [[lan_ipv6s]]
                lan_network_id = "00000000-0000-0000-0000-000000000001"
                enable = true
                update_at = 0.0

                [lan_ipv6s.config]
                mode = "slaac"
                ad_interval = 300

                [lan_ipv6s.config.ra_flag]
                managed_address_config = false
                other_config = false
                home_agent = false
                prf = 0
                nd_proxy = false
                reserved = 0

                [[lan_ipv6s.config.prefix_groups]]
                group_id = "static:fd00::/60"

                [lan_ipv6s.config.prefix_groups.parent]
                t = "static"
                base_prefix = "fd00::"
                parent_prefix_len = 60

                [lan_ipv6s.config.prefix_groups.ra]
                pool_index = 1
                preferred_lifetime = 300
                valid_lifetime = 600
            "#,
        )
        .unwrap();

        assert_eq!(config.lan_ipv6s.len(), 1);
        assert_eq!(config.lan_ipv6s[0].config.prefix_groups.len(), 1);
        assert_eq!(config.lan_ipv6s[0].config.prefix_groups[0].group_id, "static:fd00::/60");
    }
}
