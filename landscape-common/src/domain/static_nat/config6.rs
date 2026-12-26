use landscape_macro::{LdCreate, LdUpdate, LdView};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv6Addr;
use uuid::Uuid;

use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

use super::error::StaticNatConfigError;
pub use super::runtime::StaticNat6MappingRuntimeConfig;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t")]
#[serde(rename_all = "snake_case")]
pub enum StaticNat6Target {
    Address {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        ipv6: Ipv6Addr,
    },
    Local,
    Device {
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(required = false))]
        device_ids: Vec<Uuid>,
    },
}

impl StaticNat6Target {
    pub fn address(ipv6: Ipv6Addr) -> Self {
        Self::Address { ipv6 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum StaticNat6PortConfig {
    All,
    Ports { ports: Vec<u16> },
}

impl Default for StaticNat6PortConfig {
    fn default() -> Self {
        Self::Ports { ports: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, LdCreate, LdUpdate, LdView)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StaticNat6MappingConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: Option<String>,
    pub enable: bool,
    pub remark: String,
    /// Reference key into `wan_links`; `None` = unbound.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = true, value_type = Option<String>))]
    pub wan_link_id: Option<Uuid>,
    /// Net-iface name mirror, re-derived from `wan_link_id` on every save.
    /// CLEAN when 1.0.0 (dropped with the legacy name-keyed format).
    #[ld(internal)]
    pub wan_iface_name: Option<String>,
    pub port_config: StaticNat6PortConfig,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub lan_target: Option<StaticNat6Target>,
    pub l4_protocols: Vec<u8>,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl crate::database::validator::ValidatableConfig for StaticNat6MappingConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.enable {
            match self.lan_target.as_ref() {
                None => {
                    return Err(StaticNatConfigError::MissingLanTarget.into());
                }
                Some(StaticNat6Target::Device { device_ids }) if device_ids.is_empty() => {
                    return Err(StaticNatConfigError::EmptyDeviceTarget.into());
                }
                Some(StaticNat6Target::Device { device_ids })
                    if device_ids.iter().any(|id| id.is_nil()) =>
                {
                    return Err(StaticNatConfigError::InvalidDeviceTarget.into());
                }
                Some(StaticNat6Target::Device { device_ids }) => {
                    let mut seen = HashSet::new();
                    for id in device_ids {
                        if !seen.insert(id) {
                            return Err(StaticNatConfigError::DuplicateDeviceTarget.into());
                        }
                    }
                }
                _ => {}
            }
        }

        if self.enable
            && let StaticNat6PortConfig::Ports { ports } = &self.port_config
        {
            if ports.is_empty() {
                return Err(StaticNatConfigError::EmptyPortMappings.into());
            }
            let mut seen = HashSet::new();
            for (i, &port) in ports.iter().enumerate() {
                if port == 0 {
                    return Err(StaticNatConfigError::ZeroPort { field: "ports", index: i }.into());
                }
                if !seen.insert(port) {
                    return Err(StaticNatConfigError::DuplicatePort { port, index: i }.into());
                }
            }
        }

        if self.enable {
            let is_local_target = matches!(self.lan_target.as_ref(), Some(StaticNat6Target::Local))
                || matches!(
                    self.lan_target.as_ref(),
                    Some(StaticNat6Target::Address { ipv6 }) if ipv6.is_unspecified()
                );
            if matches!(self.port_config, StaticNat6PortConfig::All) && is_local_target {
                return Err(StaticNatConfigError::LocalTargetAllPortsUnsupported.into());
            }
        }

        for (i, &proto) in self.l4_protocols.iter().enumerate() {
            if proto != 6 && proto != 17 {
                return Err(
                    StaticNatConfigError::InvalidProtocol { protocol: proto, index: i }.into()
                );
            }
        }

        Ok(())
    }
}

impl LandscapeDBStore<Uuid> for StaticNat6MappingConfig {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::validator::ValidatableConfig as _;

    #[test]
    fn legacy_unspecified_address_uses_local_port_validation() {
        let config = StaticNat6MappingConfig {
            id: Uuid::nil(),
            name: None,
            enable: true,
            remark: String::new(),
            wan_link_id: None,
            wan_iface_name: None,
            port_config: StaticNat6PortConfig::All,
            lan_target: Some(StaticNat6Target::address(Ipv6Addr::UNSPECIFIED)),
            l4_protocols: vec![17],
            update_at: 0.0,
        };

        assert!(config.validate().is_err());
    }
}
