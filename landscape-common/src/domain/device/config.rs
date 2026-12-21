use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

use super::EnrolledDeviceIcon;
use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::domain::device::error::EnrolledDeviceConfigError;
use crate::domain::lan::dhcpv4::config::{
    CustomDhcpOption, validate_custom_options, validate_filter_options,
};
use crate::domain::lan::ipv6::{ipv6_iid, is_lan_iid};
use crate::net::MacAddr;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EnrolledDevice {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,

    /// None means unassigned. No DHCP or IPv6 service consumes this binding.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub lan_network_id: Option<Uuid>,

    /// The display name chosen by the user
    pub name: String,
    /// Name to show when "Private Mode" is enabled
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub fake_name: Option<String>,

    /// Show this device by default in the dashboard topology.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub show_in_topology: bool,

    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub icon: EnrolledDeviceIcon,

    /// Optional remark for the device
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub remark: Option<String>,

    /// Hostname for LAN DNS resolution (e.g., "my-phone")
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub hostname: Option<String>,

    /// Unique MacAddr for this binding
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub mac: MacAddr,
    /// Static IPv4 assignment (Optional)
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false, value_type = String))]
    pub ipv4: Option<Ipv4Addr>,
    /// Static IPv6 assignment (Optional)
    /// For static LAN prefixes, store the full IPv6 address.
    /// For PD-based IA_NA, store only the host suffix; runtime combines it with the current /64 prefix.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false, value_type = String))]
    pub ipv6: Option<Ipv6Addr>,
    /// References into the shared device tag catalog.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub tag_ids: Vec<Uuid>,

    /// Only configuration import resolves legacy tag names. Live edits use tag_ids.
    #[serde(default, rename = "tag", alias = "new_tags", skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(ignore))]
    pub legacy_tags: Vec<String>,

    /// Per-device custom DHCP options (override global DHCP server custom_options)
    /// 注意：此字段的修改需要重启 DHCP 服务才能生效。
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub dhcp_custom_options: Vec<CustomDhcpOption>,
    /// Per-device DHCP option filter blocklist (option codes to not send to this device)
    /// 注意：此字段的修改需要重启 DHCP 服务才能生效。
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub dhcp_filter_options: Vec<u8>,
}

impl EnrolledDevice {
    fn same_network_identity(&self, other: &Self) -> bool {
        self.id == other.id && self.lan_network_id == other.lan_network_id && self.mac == other.mac
    }

    pub fn same_dhcpv4_binding(&self, other: &Self) -> bool {
        self.same_network_identity(other)
            && self.ipv4 == other.ipv4
            && self.hostname == other.hostname
            && self.dhcp_custom_options == other.dhcp_custom_options
            && self.dhcp_filter_options == other.dhcp_filter_options
    }

    pub fn same_ipv6_binding(&self, other: &Self) -> bool {
        self.same_network_identity(other) && self.ipv6 == other.ipv6
    }

    // The LAN directory consumes the display name as well as the network bindings.
    pub fn same_runtime_config(&self, other: &Self) -> bool {
        self.name == other.name && self.same_dhcpv4_binding(other) && self.same_ipv6_binding(other)
    }
}

impl LandscapeDBStore<Uuid> for EnrolledDevice {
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

impl ValidatableConfig for EnrolledDevice {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if !self.legacy_tags.is_empty() {
            return Err(EnrolledDeviceConfigError::TagIdsRequired.into());
        }
        self.icon.validate()?;
        validate_custom_options(&self.dhcp_custom_options)?;
        validate_filter_options(&self.dhcp_filter_options)?;

        if let Some(ref hostname) = self.hostname {
            validate_device_hostname(hostname)?;
        }

        if let Some(ipv4) = self.ipv4
            && ipv4.is_unspecified()
        {
            return Err(EnrolledDeviceConfigError::ReservedIpv4 { ipv4 }.into());
        }

        Ok(())
    }
}

/// Validate a device hostname (RFC 3490/3492 IDNA; trimmed Unicode is stored,
/// DNS resolves Punycode).
pub fn validate_device_hostname(hostname: &str) -> Result<(), EnrolledDeviceConfigError> {
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        return Err(EnrolledDeviceConfigError::EmptyHostname);
    }

    let ascii = idna::domain_to_ascii(trimmed).map_err(|_| {
        EnrolledDeviceConfigError::InvalidHostname { hostname: hostname.to_string() }
    })?;
    if ascii.len() > 253 {
        return Err(EnrolledDeviceConfigError::HostnameTooLong { hostname: hostname.to_string() });
    }
    for label in ascii.split('.') {
        if label.is_empty() {
            return Err(EnrolledDeviceConfigError::InvalidHostname {
                hostname: hostname.to_string(),
            });
        }
        if label.len() > 63 {
            return Err(EnrolledDeviceConfigError::HostnameTooLong {
                hostname: hostname.to_string(),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(EnrolledDeviceConfigError::InvalidHostname {
                hostname: hostname.to_string(),
            });
        }
    }

    Ok(())
}

pub fn should_validate_static_ipv6_suffix(old_ipv6: Option<Ipv6Addr>, new_ipv6: Ipv6Addr) -> bool {
    old_ipv6 != Some(new_ipv6)
}

pub fn validate_static_ipv6_suffix(ipv6: Ipv6Addr) -> Result<(), EnrolledDeviceConfigError> {
    if ipv6.is_unspecified() {
        return Err(EnrolledDeviceConfigError::ReservedIpv6);
    }

    if u128::from(ipv6) >> 64 != 0 {
        return Err(EnrolledDeviceConfigError::Ipv6NotHostSuffix { ipv6 });
    }

    if !is_lan_iid(ipv6_iid(ipv6)) {
        return Err(EnrolledDeviceConfigError::Ipv6InvalidLanIid { ipv6 });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_updates_only_affect_the_relevant_bindings() {
        let original: EnrolledDevice = serde_json::from_value(serde_json::json!({
            "name": "NAS", "mac": "02:00:00:00:00:01", "lan_network_id": Uuid::new_v4(),
            "ipv4": "192.0.2.10", "ipv6": "::10"
        }))
        .unwrap();
        let mut edited = original.clone();
        edited.tag_ids.push(Uuid::new_v4());
        edited.icon = EnrolledDeviceIcon::Preset { name: super::super::DeviceIconPreset::Nas };
        edited.show_in_topology = true;
        edited.remark = Some("Office".into());
        edited.fake_name = Some("Test".into());
        edited.update_at += 1.0;
        assert!(original.same_runtime_config(&edited));
        edited.name = "Storage".into();
        assert!(!original.same_runtime_config(&edited));
        assert!(original.same_dhcpv4_binding(&edited));
        assert!(original.same_ipv6_binding(&edited));

        for (key, value) in [
            ("ipv4", serde_json::json!("192.0.2.11")),
            ("hostname", serde_json::json!("nas")),
            ("dhcp_filter_options", serde_json::json!([66])),
            ("dhcp_custom_options", serde_json::json!([{"BootfileName":"boot.ipxe"}])),
            ("ipv6", serde_json::json!("::11")),
            ("mac", serde_json::json!("02:00:00:00:00:02")),
            ("lan_network_id", serde_json::json!(null)),
        ] {
            let mut json = serde_json::to_value(&original).unwrap();
            json[key] = value;
            let changed = serde_json::from_value(json).unwrap();
            assert!(!original.same_runtime_config(&changed), "{key}");
            assert_eq!(original.same_dhcpv4_binding(&changed), key == "ipv6", "{key}");
            assert_eq!(
                original.same_ipv6_binding(&changed),
                !matches!(key, "mac" | "lan_network_id" | "ipv6"),
                "{key}"
            );
        }
    }

    #[test]
    fn static_ipv6_suffix_accepts_the_top_of_the_lan_namespace() {
        let suffix = "::7fff:ffff:ffff:ffff".parse().unwrap();
        assert!(validate_static_ipv6_suffix(suffix).is_ok());
    }

    #[test]
    fn static_ipv6_suffix_rejects_the_wan_namespace() {
        let suffix = "::8000:0:0:0".parse().unwrap();
        assert!(matches!(
            validate_static_ipv6_suffix(suffix),
            Err(EnrolledDeviceConfigError::Ipv6InvalidLanIid { .. })
        ));
    }

    #[test]
    fn static_ipv6_suffix_still_rejects_a_full_address() {
        let address = "2001:db8::100".parse().unwrap();
        assert!(matches!(
            validate_static_ipv6_suffix(address),
            Err(EnrolledDeviceConfigError::Ipv6NotHostSuffix { .. })
        ));
    }

    #[test]
    fn unchanged_legacy_suffix_does_not_require_new_value_validation() {
        let suffix = "::8000:0:0:1".parse().unwrap();
        assert!(!should_validate_static_ipv6_suffix(Some(suffix), suffix));
    }

    #[test]
    fn newly_added_or_changed_suffix_requires_validation() {
        let suffix = "::8000:0:0:1".parse().unwrap();
        assert!(should_validate_static_ipv6_suffix(None, suffix));
        assert!(should_validate_static_ipv6_suffix(Some("::100".parse().unwrap()), suffix));
    }

    #[test]
    fn device_hostname_validation_covers_empty_invalid_and_length_bounds() {
        assert!(matches!(
            validate_device_hostname("   "),
            Err(EnrolledDeviceConfigError::EmptyHostname)
        ));
        assert!(matches!(
            validate_device_hostname("-bad"),
            Err(EnrolledDeviceConfigError::InvalidHostname { .. })
        ));
        assert!(matches!(
            validate_device_hostname(&"a".repeat(64)),
            Err(EnrolledDeviceConfigError::HostnameTooLong { .. })
        ));
        assert!(validate_device_hostname("my-phone").is_ok());
    }
}
