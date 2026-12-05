use sea_orm::{DeriveActiveEnum, EnumIter, prelude::StringLen};
use serde::{Deserialize, Serialize};

use crate::LANDSCAPE_DEFAULT_LAN_NAME;
use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::domain::iface::error::IfaceConfigError;
use crate::utils::time::get_f64_timestamp;

pub const MAX_IFACE_NAME_LEN: usize = 15;
pub const MIN_VLAN_ID: u16 = 1;
pub const MAX_VLAN_ID: u16 = 4094;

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

    pub fn crate_vlan(
        name: String,
        parent_dev_name: String,
        vlan_id: u16,
        protocol: VlanProto,
        zone_type: Option<IfaceZoneType>,
    ) -> NetworkIfaceConfig {
        NetworkIfaceConfig {
            name,
            create_dev_type: CreateDevType::Vlan(VlanIfaceConfig {
                parent_dev_name,
                vlan_id,
                protocol,
            }),
            controller_name: None,
            enable_in_boot: true,
            zone_type: zone_type.unwrap_or_default(),
            wifi_mode: WifiMode::default(),
            xps_rps: None,
            update_at: get_f64_timestamp(),
        }
    }

    pub fn vlan_config(&self) -> Option<&VlanIfaceConfig> {
        self.create_dev_type.vlan_config()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum CreateDevType {
    #[default]
    NoNeedToCreate,
    Bridge,
    Vlan(VlanIfaceConfig),
}

impl CreateDevType {
    pub fn is_vlan(&self) -> bool {
        matches!(self, Self::Vlan(_))
    }

    pub fn vlan_config(&self) -> Option<&VlanIfaceConfig> {
        match self {
            Self::Vlan(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Decode a persisted JSON value while tolerating extra per-variant fields,
    /// truncated rollback payloads, or unknown future variants without panicking.
    pub fn from_db_json(value: serde_json::Value) -> Self {
        if let Ok(dev_type) = serde_json::from_value::<Self>(value.clone()) {
            return dev_type;
        }
        match value.get("t").and_then(|v| v.as_str()) {
            Some("bridge") => Self::Bridge,
            Some("no_need_to_create") => Self::NoNeedToCreate,
            other => {
                tracing::warn!(
                    tag = ?other,
                    raw = %value,
                    "unreadable persisted create_dev_type; falling back to no_need_to_create"
                );
                Self::NoNeedToCreate
            }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum VlanProto {
    #[default]
    Ieee8021Q,
    Ieee8021Ad,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VlanIfaceConfig {
    pub parent_dev_name: String,
    pub vlan_id: u16,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub protocol: VlanProto,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[derive(EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(100))", rename_all = "snake_case")]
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
#[derive(EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(100))", rename_all = "snake_case")]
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

pub fn validate_bridge_name(name: &str) -> Result<(), IfaceConfigError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(IfaceConfigError::EmptyBridgeName);
    }
    if trimmed != name
        || name == "lo"
        || name.len() > MAX_IFACE_NAME_LEN
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(IfaceConfigError::InvalidBridgeName {
            name: name.to_string(),
            max_len: MAX_IFACE_NAME_LEN,
        });
    }
    Ok(())
}

pub fn validate_iface_name(name: &str, field: &'static str) -> Result<(), IfaceConfigError> {
    if name.is_empty() {
        return Err(IfaceConfigError::EmptyIfaceName { field });
    }
    if name.len() > MAX_IFACE_NAME_LEN {
        return Err(IfaceConfigError::IfaceNameTooLong {
            field,
            name: name.to_string(),
            max_len: MAX_IFACE_NAME_LEN,
        });
    }
    if name == "."
        || name == ".."
        || name.chars().any(|ch| ch == '/' || ch == '\0' || ch.is_whitespace())
    {
        return Err(IfaceConfigError::InvalidIfaceName { field, name: name.to_string() });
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

pub fn validate_vlan_id(vlan_id: u16) -> Result<(), IfaceConfigError> {
    if !(MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vlan_id) {
        return Err(IfaceConfigError::InvalidVlanId {
            vlan_id,
            min: MIN_VLAN_ID,
            max: MAX_VLAN_ID,
        });
    }
    Ok(())
}

impl NetworkIfaceConfig {
    pub fn validate_config(&self) -> Result<(), IfaceConfigError> {
        if matches!(self.create_dev_type, CreateDevType::Bridge) {
            validate_bridge_name(&self.name)?;
        } else {
            validate_iface_name(&self.name, "interface name")?;
        }
        if let Some(ref balance) = self.xps_rps {
            validate_cpu_soft_balance(balance)?;
        }

        if let Some(controller) = &self.controller_name {
            validate_iface_name(controller, "controller_name")?;
            if controller == &self.name {
                return Err(IfaceConfigError::SelfController { name: self.name.clone() });
            }
        }

        if let CreateDevType::Vlan(vlan_cfg) = &self.create_dev_type {
            validate_iface_name(&vlan_cfg.parent_dev_name, "parent_dev_name")?;
            if vlan_cfg.parent_dev_name == self.name {
                return Err(IfaceConfigError::VlanSelfParent { name: self.name.clone() });
            }
            validate_vlan_id(vlan_cfg.vlan_id)?;
        }

        Ok(())
    }
}

impl ValidatableConfig for NetworkIfaceConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        self.validate_config().map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::init::InitConfig;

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
        let vlan = CreateDevType::Vlan(VlanIfaceConfig {
            parent_dev_name: "eth1".to_string(),
            vlan_id: 105,
            protocol: VlanProto::Ieee8021Ad,
        });
        assert_eq!(
            serde_json::to_value(&vlan).unwrap(),
            serde_json::json!({
                "t": "vlan",
                "parent_dev_name": "eth1",
                "vlan_id": 105,
                "protocol": "ieee8021_ad",
            })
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
        assert_eq!(
            serde_json::from_value::<CreateDevType>(serde_json::json!({
                "t": "vlan",
                "parent_dev_name": "eth1",
                "vlan_id": 105,
            }))
            .unwrap(),
            CreateDevType::Vlan(VlanIfaceConfig {
                parent_dev_name: "eth1".to_string(),
                vlan_id: 105,
                protocol: VlanProto::Ieee8021Q,
            })
        );
        assert!(
            serde_json::from_value::<CreateDevType>(serde_json::json!({ "t": "vlan" })).is_err()
        );
        assert_eq!(
            CreateDevType::from_db_json(serde_json::json!({ "t": "bridge", "future": true })),
            CreateDevType::Bridge
        );
        assert_eq!(
            CreateDevType::from_db_json(serde_json::json!({ "t": "vlan" })),
            CreateDevType::NoNeedToCreate
        );
        assert_eq!(
            CreateDevType::from_db_json(serde_json::json!({ "t": "macvlan", "mode": "bridge" })),
            CreateDevType::NoNeedToCreate
        );
    }

    #[test]
    fn valid_vlan_configs_pass_validation() {
        let q_min = NetworkIfaceConfig::crate_vlan(
            "eth0.1".to_string(),
            "eth0".to_string(),
            1,
            VlanProto::Ieee8021Q,
            Some(IfaceZoneType::Wan),
        );
        assert!(q_min.validate().is_ok());

        let q_max = NetworkIfaceConfig::crate_vlan(
            "dummy0.4094".to_string(),
            "dummy0".to_string(),
            4094,
            VlanProto::Ieee8021Ad,
            Some(IfaceZoneType::Lan),
        );
        assert!(q_max.validate().is_ok());
    }

    #[test]
    fn rejects_reserved_or_out_of_range_vlan_ids() {
        for bad_id in [0_u16, 4095, 5000, u16::MAX] {
            let cfg = NetworkIfaceConfig::crate_vlan(
                "eth0.100".to_string(),
                "eth0".to_string(),
                bad_id,
                VlanProto::Ieee8021Q,
                None,
            );
            assert!(
                matches!(
                    cfg.validate(),
                    Err(ServiceConfigError::Iface(IfaceConfigError::InvalidVlanId {
                        vlan_id,
                        min: MIN_VLAN_ID,
                        max: MAX_VLAN_ID,
                    })) if vlan_id == bad_id
                ),
                "expected vlan_id {bad_id} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_iface_names_and_self_parent() {
        let empty = NetworkIfaceConfig::crate_vlan(
            "".to_string(),
            "eth0".to_string(),
            100,
            VlanProto::Ieee8021Q,
            None,
        );
        assert!(matches!(
            empty.validate(),
            Err(ServiceConfigError::Iface(IfaceConfigError::EmptyIfaceName { .. }))
        ));

        let too_long = NetworkIfaceConfig::crate_vlan(
            "eth0123456789012".to_string(),
            "eth0".to_string(),
            100,
            VlanProto::Ieee8021Q,
            None,
        );
        assert!(matches!(
            too_long.validate(),
            Err(ServiceConfigError::Iface(IfaceConfigError::IfaceNameTooLong { .. }))
        ));

        for bad_name in [".", "..", "eth0/100", "eth0 100", "eth0\0a"] {
            let cfg = NetworkIfaceConfig::crate_vlan(
                bad_name.to_string(),
                "eth0".to_string(),
                100,
                VlanProto::Ieee8021Q,
                None,
            );
            assert!(
                matches!(
                    cfg.validate(),
                    Err(ServiceConfigError::Iface(IfaceConfigError::InvalidIfaceName { .. }))
                ),
                "expected name '{bad_name}' to be rejected"
            );
        }

        let self_parent = NetworkIfaceConfig::crate_vlan(
            "eth0.100".to_string(),
            "eth0.100".to_string(),
            100,
            VlanProto::Ieee8021Q,
            None,
        );
        assert!(matches!(
            self_parent.validate(),
            Err(ServiceConfigError::Iface(IfaceConfigError::VlanSelfParent { .. }))
        ));
    }

    #[test]
    fn toml_roundtrips_tagged_create_dev_type_for_phy_bridge_and_vlan() {
        let phy = NetworkIfaceConfig {
            name: "eth0".to_string(),
            create_dev_type: CreateDevType::NoNeedToCreate,
            controller_name: None,
            zone_type: IfaceZoneType::Undefined,
            enable_in_boot: true,
            wifi_mode: WifiMode::Undefined,
            xps_rps: None,
            update_at: 1.0,
        };
        let bridge =
            NetworkIfaceConfig::crate_bridge("br_lan".to_string(), Some(IfaceZoneType::Lan));
        let phy_only = InitConfig {
            version: crate::VERSION.to_string(),
            ifaces: vec![phy.clone(), bridge.clone()],
            ..Default::default()
        };
        let phy_toml = toml::to_string(&phy_only).unwrap();
        assert!(
            !phy_toml.contains("vlan_config"),
            "interfaces must not emit legacy vlan_config key in TOML: {phy_toml}"
        );
        assert!(
            phy_toml.contains("[ifaces.create_dev_type]\nt = \"bridge\""),
            "bridge interface must emit tagged create_dev_type in TOML: {phy_toml}"
        );

        let vlan_q = NetworkIfaceConfig::crate_vlan(
            "eth0.100".to_string(),
            "eth0".to_string(),
            100,
            VlanProto::Ieee8021Q,
            Some(IfaceZoneType::Wan),
        );
        let vlan_ad = NetworkIfaceConfig::crate_vlan(
            "eth0.200".to_string(),
            "eth0".to_string(),
            200,
            VlanProto::Ieee8021Ad,
            None,
        );
        let with_vlan = InitConfig {
            version: crate::VERSION.to_string(),
            ifaces: vec![phy, bridge, vlan_q, vlan_ad],
            ..Default::default()
        };
        let serialized = toml::to_string(&with_vlan).unwrap();
        assert!(
            serialized.contains("[ifaces.create_dev_type]\nt = \"vlan\""),
            "VLAN interface must emit tagged create_dev_type in TOML: {serialized}"
        );
        let parsed: InitConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed.ifaces.len(), 4);
        assert_eq!(
            parsed.ifaces[2].create_dev_type,
            CreateDevType::Vlan(VlanIfaceConfig {
                parent_dev_name: "eth0".to_string(),
                vlan_id: 100,
                protocol: VlanProto::Ieee8021Q,
            })
        );
        assert_eq!(
            parsed.ifaces[3].create_dev_type,
            CreateDevType::Vlan(VlanIfaceConfig {
                parent_dev_name: "eth0".to_string(),
                vlan_id: 200,
                protocol: VlanProto::Ieee8021Ad,
            })
        );
    }
}
