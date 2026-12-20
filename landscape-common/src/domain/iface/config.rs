use serde::{Deserialize, Serialize};

use crate::LANDSCAPE_DEFAULT_LAN_NAME;
use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::domain::iface::error::IfaceConfigError;
use crate::utils::time::get_f64_timestamp;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkIfaceConfig {
    pub name: String,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub create_dev_type: CreateDevType,
    pub controller_name: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub zone_type: IfaceZoneType,
    #[serde(default = "yes")]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub enable_in_boot: bool,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub wifi_mode: WifiMode,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub xps_rps: Option<IfaceCpuSoftBalance>,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl LandscapeDBStore<String> for NetworkIfaceConfig {
    fn get_id(&self) -> String {
        self.name.clone()
    }
    fn get_update_at(&self) -> f64 {
        self.update_at
    }
    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

fn yes() -> bool {
    true
}

impl NetworkIfaceConfig {
    pub fn get_iface_name(&self) -> String {
        self.name.clone()
    }

    pub fn crate_default_br_lan() -> NetworkIfaceConfig {
        NetworkIfaceConfig::crate_bridge(
            LANDSCAPE_DEFAULT_LAN_NAME.into(),
            Some(IfaceZoneType::Lan),
        )
    }

    pub fn crate_bridge(name: String, zone_type: Option<IfaceZoneType>) -> NetworkIfaceConfig {
        NetworkIfaceConfig {
            name,
            create_dev_type: CreateDevType::Bridge,
            controller_name: None,
            enable_in_boot: true,
            zone_type: zone_type.unwrap_or_default(),
            wifi_mode: WifiMode::default(),
            xps_rps: None,
            update_at: get_f64_timestamp(),
        }
    }

    pub fn create_vlan(
        name: String,
        parent_iface_name: String,
        vlan_id: u16,
        zone_type: Option<IfaceZoneType>,
    ) -> NetworkIfaceConfig {
        NetworkIfaceConfig {
            name,
            create_dev_type: CreateDevType::Vlan { parent_iface_name, vlan_id },
            controller_name: None,
            enable_in_boot: true,
            zone_type: zone_type.unwrap_or_default(),
            wifi_mode: WifiMode::default(),
            xps_rps: None,
            update_at: get_f64_timestamp(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum CreateDevType {
    #[default]
    NoNeedToCreate,
    Bridge,
    Vlan {
        parent_iface_name: String,
        vlan_id: u16,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WifiMode {
    #[default]
    Undefined,
    Client,
    #[serde(rename = "ap")]
    AP,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum IfaceZoneType {
    #[default]
    Undefined,
    Wan,
    Lan,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct IfaceCpuSoftBalance {
    pub xps: String,
    pub rps: String,
}

const IFACE_NAME_MAX_LEN: usize = 15;

pub fn validate_bridge_name(name: &str) -> Result<(), IfaceConfigError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(IfaceConfigError::EmptyBridgeName);
    }
    if trimmed != name
        || name == "lo"
        || name.len() > IFACE_NAME_MAX_LEN
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(IfaceConfigError::InvalidBridgeName {
            name: name.to_string(),
            max_len: IFACE_NAME_MAX_LEN,
        });
    }
    Ok(())
}

pub const VLAN_ID_MIN: u16 = 1;
pub const VLAN_ID_MAX: u16 = 4094;

pub fn validate_vlan_name(name: &str) -> Result<(), IfaceConfigError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(IfaceConfigError::EmptyVlanName);
    }
    if trimmed != name
        || matches!(name, "lo" | "." | "..")
        || name.len() > IFACE_NAME_MAX_LEN
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(IfaceConfigError::InvalidVlanName {
            name: name.to_string(),
            max_len: IFACE_NAME_MAX_LEN,
        });
    }
    Ok(())
}

pub fn validate_vlan_config(
    name: &str,
    parent_iface_name: &str,
    vlan_id: u16,
) -> Result<(), IfaceConfigError> {
    validate_vlan_name(name)?;
    let parent_trimmed = parent_iface_name.trim();
    if parent_trimmed.is_empty()
        || parent_trimmed != parent_iface_name
        || parent_trimmed == "lo"
        || parent_trimmed == name
        || crate::domain::lan::network::is_switch_iface(parent_iface_name)
    {
        return Err(IfaceConfigError::InvalidVlanParent { name: parent_iface_name.to_string() });
    }
    if !(VLAN_ID_MIN..=VLAN_ID_MAX).contains(&vlan_id) {
        return Err(IfaceConfigError::InvalidVlanId { vlan_id });
    }
    Ok(())
}

pub fn validate_cpu_soft_balance(balance: &IfaceCpuSoftBalance) -> Result<(), IfaceConfigError> {
    fn check_mask(field: &'static str, value: &str) -> Result<(), IfaceConfigError> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || !trimmed
                .split(',')
                .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(IfaceConfigError::InvalidCpuBalanceMask {
                field,
                value: value.to_string(),
            });
        }
        Ok(())
    }

    check_mask("xps", &balance.xps)?;
    check_mask("rps", &balance.rps)?;
    Ok(())
}

impl ValidatableConfig for NetworkIfaceConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        use crate::domain::lan::network::is_switch_iface;
        if is_switch_iface(&self.name)
            || self.controller_name.as_deref().is_some_and(is_switch_iface)
        {
            return Err(IfaceConfigError::NotManageable { name: self.name.clone() }.into());
        }
        match &self.create_dev_type {
            CreateDevType::Bridge => validate_bridge_name(&self.name)?,
            CreateDevType::Vlan { parent_iface_name, vlan_id } => {
                validate_vlan_config(&self.name, parent_iface_name, *vlan_id)?;
            }
            CreateDevType::NoNeedToCreate => {}
        }
        if let Some(ref balance) = self.xps_rps {
            validate_cpu_soft_balance(balance)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_name_validation_rejects_empty_lo_whitespace_and_overlong_names() {
        assert!(matches!(validate_bridge_name("  "), Err(IfaceConfigError::EmptyBridgeName)));
        assert!(matches!(
            validate_bridge_name("lo"),
            Err(IfaceConfigError::InvalidBridgeName { .. })
        ));
        assert!(matches!(
            validate_bridge_name(" br0"),
            Err(IfaceConfigError::InvalidBridgeName { .. })
        ));
        assert!(matches!(
            validate_bridge_name("bridge_name_too_long_16"),
            Err(IfaceConfigError::InvalidBridgeName { .. })
        ));
        assert!(validate_bridge_name("br_lan-0").is_ok());
    }

    #[test]
    fn cpu_soft_balance_validates_hex_cpumask_segments() {
        assert!(
            validate_cpu_soft_balance(&IfaceCpuSoftBalance { xps: "f".into(), rps: "0,ff".into() })
                .is_ok()
        );
        assert!(matches!(
            validate_cpu_soft_balance(&IfaceCpuSoftBalance { xps: "".into(), rps: "1".into() }),
            Err(IfaceConfigError::InvalidCpuBalanceMask { field: "xps", .. })
        ));
        assert!(matches!(
            validate_cpu_soft_balance(&IfaceCpuSoftBalance { xps: "1".into(), rps: "zz".into() }),
            Err(IfaceConfigError::InvalidCpuBalanceMask { field: "rps", .. })
        ));
    }

    #[test]
    fn create_dev_type_uses_tagged_json_format() {
        assert_eq!(
            serde_json::to_value(&CreateDevType::NoNeedToCreate).unwrap(),
            serde_json::json!({ "t": "no_need_to_create" })
        );
        assert_eq!(
            serde_json::to_value(&CreateDevType::Bridge).unwrap(),
            serde_json::json!({ "t": "bridge" })
        );
        assert_eq!(
            serde_json::from_value::<CreateDevType>(serde_json::json!({ "t": "bridge" })).unwrap(),
            CreateDevType::Bridge
        );
        assert_eq!(
            serde_json::from_value::<CreateDevType>(
                serde_json::json!({ "t": "no_need_to_create" })
            )
            .unwrap(),
            CreateDevType::NoNeedToCreate
        );
        let vlan = CreateDevType::Vlan { parent_iface_name: "eth0".into(), vlan_id: 100 };
        assert_eq!(
            serde_json::to_value(&vlan).unwrap(),
            serde_json::json!({ "t": "vlan", "parent_iface_name": "eth0", "vlan_id": 100 })
        );
        assert_eq!(
            serde_json::from_value::<CreateDevType>(
                serde_json::json!({ "t": "vlan", "parent_iface_name": "eth0", "vlan_id": 100 })
            )
            .unwrap(),
            vlan
        );
    }

    #[test]
    fn vlan_validation_checks_name_parent_and_id_bounds() {
        assert!(validate_vlan_config("eth0.100", "eth0", 100).is_ok());
        assert!(validate_vlan_config("vlan_4094", "eth0", 4094).is_ok());
        assert!(matches!(
            validate_vlan_config("  ", "eth0", 100),
            Err(IfaceConfigError::EmptyVlanName)
        ));
        assert!(matches!(
            validate_vlan_config("eth0.10000000000", "eth0", 100),
            Err(IfaceConfigError::InvalidVlanName { .. })
        ));
        assert!(matches!(
            validate_vlan_config("eth0.0", "eth0", 0),
            Err(IfaceConfigError::InvalidVlanId { vlan_id: 0 })
        ));
        assert!(matches!(
            validate_vlan_config("eth0.4095", "eth0", 4095),
            Err(IfaceConfigError::InvalidVlanId { vlan_id: 4095 })
        ));
        assert!(matches!(
            validate_vlan_config("lo.10", "lo", 10),
            Err(IfaceConfigError::InvalidVlanParent { .. })
        ));
        assert!(matches!(
            validate_vlan_config("eth0", "eth0", 10),
            Err(IfaceConfigError::InvalidVlanParent { .. })
        ));
    }
}
