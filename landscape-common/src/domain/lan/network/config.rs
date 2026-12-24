use landscape_macro::{LdCreate, LdUpdate};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::error::LanNetworkConfigError;
use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::domain::iface::{
    CreateDevType, IfaceZoneType, NetworkIfaceConfig, VLAN_ID_MAX, VLAN_ID_MIN, WifiMode,
};
use crate::net::MacAddr;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

pub const LAN_BRIDGE_NAME: &str = "ld_sw";
/// The optional native LAN has its own slot.
pub const MAX_TAGGED_LANS_PER_IFACE: usize = 8;

/// Validate the complete membership of one interface, including mode changes.
pub fn validate_iface_modes(
    iface_name: &str,
    modes: impl IntoIterator<Item = bool>,
) -> Result<(), LanNetworkConfigError> {
    let mut tagged_count = 0;
    let mut has_untagged = false;
    for tagged in modes {
        if tagged {
            tagged_count += 1;
            if tagged_count > MAX_TAGGED_LANS_PER_IFACE {
                return Err(LanNetworkConfigError::TooManyTagged {
                    iface_name: iface_name.to_owned(),
                    max: MAX_TAGGED_LANS_PER_IFACE,
                });
            }
        } else if has_untagged {
            return Err(LanNetworkConfigError::DuplicateUntagged {
                iface_name: iface_name.to_owned(),
            });
        } else {
            has_untagged = true;
        }
    }
    Ok(())
}

pub fn is_switch_iface(name: &str) -> bool {
    name == LAN_BRIDGE_NAME
        || name.strip_prefix(LAN_BRIDGE_NAME).is_some_and(|s| s.starts_with('.'))
}

pub fn svi_name(vid: u16) -> String {
    format!("{LAN_BRIDGE_NAME}.{vid}")
}

pub use crate::domain::iface::is_valid_port_name as is_valid_member_name;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum LanNetworkMode {
    Interface {
        iface_name: String,
        #[serde(default)]
        create_bridge: bool,
    },
    VlanFiltering {
        vid: u16,
        #[serde(default)]
        pcp: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LanNetworkSource {
    #[default]
    Manual,
    Container,
}

/// Stable LAN identity. Membership and each LAN service are stored separately.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, LdCreate, LdUpdate)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanNetworkConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    /// Display name only. Changing it or the VID keeps all references intact.
    #[serde(default)]
    pub name: String,
    pub mode: LanNetworkMode,
    #[serde(default)]
    pub enable_routing: bool,
    #[serde(default)]
    pub mac: Option<MacAddr>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub source: LanNetworkSource,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

/// One interface on a LAN. An interface can carry multiple tagged LANs and one untagged LAN.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanNetworkMemberConfig {
    pub lan_network_id: Uuid,
    pub iface_name: String,
    /// False assigns the switch PVID. Linux VLAN devices and WiFi APs
    /// must join untagged, leaving wire encapsulation to the device.
    #[serde(default)]
    pub tagged: bool,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl LanNetworkConfig {
    pub fn vid(&self) -> Option<u16> {
        match self.mode {
            LanNetworkMode::Interface { .. } => None,
            LanNetworkMode::VlanFiltering { vid, .. } => Some(vid),
        }
    }

    pub fn iface_name(&self) -> String {
        match &self.mode {
            LanNetworkMode::Interface { iface_name, .. } => iface_name.clone(),
            LanNetworkMode::VlanFiltering { vid, .. } => svi_name(*vid),
        }
    }
}

/// Read-only view of both LAN tables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanTopology {
    pub networks: Vec<LanNetworkConfig>,
    pub members: Vec<LanNetworkMemberConfig>,
}

impl LanNetworkMemberConfig {
    /// Check both membership writes and changes to an existing member device.
    pub fn validate_iface(&self, iface: &NetworkIfaceConfig) -> Result<(), LanNetworkConfigError> {
        if self.iface_name != iface.name
            || iface.create_dev_type == CreateDevType::Bridge
            || iface.zone_type != IfaceZoneType::Lan
            || iface.controller_name.is_some()
        {
            return Err(LanNetworkConfigError::InvalidMember {
                iface_name: self.iface_name.clone(),
            });
        }
        if self.tagged
            && (matches!(iface.create_dev_type, CreateDevType::Vlan { .. })
                || iface.wifi_mode == WifiMode::AP)
        {
            return Err(LanNetworkConfigError::UntaggedOnly {
                iface_name: self.iface_name.clone(),
            });
        }
        Ok(())
    }
}

impl LandscapeDBStore<Uuid> for LanNetworkConfig {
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

impl LandscapeDBStore<(Uuid, String)> for LanNetworkMemberConfig {
    fn get_id(&self) -> (Uuid, String) {
        (self.lan_network_id, self.iface_name.clone())
    }

    fn get_update_at(&self) -> f64 {
        self.update_at
    }

    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl ValidatableConfig for LanNetworkConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.id.is_nil() {
            return Err(LanNetworkConfigError::InvalidId.into());
        }
        match &self.mode {
            LanNetworkMode::Interface { iface_name, create_bridge } => {
                if !is_valid_member_name(iface_name)
                    || (*create_bridge
                        && crate::domain::iface::requires_external_lifecycle(iface_name))
                {
                    return Err(LanNetworkConfigError::InvalidIfaceName {
                        iface_name: iface_name.clone(),
                    }
                    .into());
                }
                if !create_bridge && self.mac.is_some() {
                    return Err(LanNetworkConfigError::InvalidMac.into());
                }
            }
            LanNetworkMode::VlanFiltering { vid, pcp } => {
                if !(VLAN_ID_MIN..=VLAN_ID_MAX).contains(vid) {
                    return Err(LanNetworkConfigError::InvalidVid { vid: *vid }.into());
                }
                if *pcp > 7 {
                    return Err(LanNetworkConfigError::InvalidPcp { pcp: *pcp }.into());
                }
            }
        }
        if self.mac.is_some_and(|mac| mac.is_zero() || mac.is_multicast()) {
            return Err(LanNetworkConfigError::InvalidMac.into());
        }
        Ok(())
    }
}

impl ValidatableConfig for LanNetworkMemberConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.lan_network_id.is_nil() {
            return Err(LanNetworkConfigError::InvalidId.into());
        }
        if !is_valid_member_name(&self.iface_name) {
            return Err(LanNetworkConfigError::InvalidIfaceName {
                iface_name: self.iface_name.clone(),
            }
            .into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn independent_network_and_member_keys() {
        let network: LanNetworkConfig =
            serde_json::from_value(json!({"mode":{"t":"vlan_filtering","vid": 1}})).unwrap();
        network.validate().unwrap();
        assert_eq!((network.vid(), network.mac), (Some(1), None));
        let mut member: LanNetworkMemberConfig = serde_json::from_value(json!({
            "lan_network_id": network.id, "iface_name": "eth0"
        }))
        .unwrap();
        member.validate().unwrap();
        assert!(!member.tagged);
        member.tagged = true;
        assert_eq!(member.get_id(), (network.get_id(), "eth0".into()));
        for name in ["", "eth 0", "lo", "ld_sw", "ld_sw.10", "too-long-for-linux"] {
            member.iface_name = name.into();
            assert!(member.validate().is_err());
        }
    }

    #[test]
    fn validate_vlan_fields_and_mac() {
        let mut network: LanNetworkConfig = serde_json::from_value(json!({
            "mode":{"t":"vlan_filtering","vid": 4094, "pcp": 7}, "mac": "02:00:00:00:00:01"
        }))
        .unwrap();
        network.validate().unwrap();
        for vid in [0, 4095] {
            assert!(
                LanNetworkConfig {
                    mode: LanNetworkMode::VlanFiltering { vid, pcp: 0 },
                    ..network.clone()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            LanNetworkConfig {
                mode: LanNetworkMode::VlanFiltering { vid: 1, pcp: 8 },
                ..network.clone()
            }
            .validate()
            .is_err()
        );
        for mac in [MacAddr::zero(), MacAddr::broadcast()] {
            network.mac = Some(mac);
            assert!(network.validate().is_err());
        }
    }
}

/// One legacy service whose original interface did not map to a LAN.
/// Retained across export/import and excluded from service startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanLanService {
    pub id: Uuid,
    pub kind: String,
    pub iface_name: String,
    pub enable: bool,
    /// Original JSON retained verbatim, including disabled or obsolete settings.
    pub config: String,
    pub update_at: f64,
}
