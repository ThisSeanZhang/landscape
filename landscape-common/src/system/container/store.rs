//! Persisted (database) models for the native container subsystem.
//!
//! These are the **desired state** rows. Runtime state (netns/veth/routes) is
//! derived by the reconciler and never persisted.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::repository::LandscapeDBStore;
use crate::system::container::{ContainerConfig, ContainerNetworkConfig, ContainerNetworkMode};
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

fn default_true() -> bool {
    true
}

/// A managed container bridge network.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerNetwork {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enable: bool,
    pub bridge_name: String,
    pub gateway: String,
    pub prefix: u8,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl ContainerNetwork {
    pub fn bridge_config(&self) -> ContainerNetworkConfig {
        ContainerNetworkConfig {
            name: self.name.clone(),
            bridge_name: self.bridge_name.clone(),
            gateway: self.gateway.clone(),
            prefix: self.prefix,
        }
    }
}

impl LandscapeDBStore<Uuid> for ContainerNetwork {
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

/// A managed container.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Container {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Container spec: name/image/args/env/mounts/security/restart/labels.
    pub config: ContainerConfig,
    #[serde(default)]
    pub network_mode: ContainerNetworkMode,
    /// Referenced bridge network id (only for `bridge` mode).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub network_id: Option<Uuid>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub ipv4: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub host_ipv4: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub mac: Option<String>,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl LandscapeDBStore<Uuid> for Container {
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

use std::net::Ipv4Addr;

use crate::database::ServiceConfigError;
use crate::database::validator::ValidatableConfig;
use crate::system::container::ContainerApiError;
use crate::system::container::flow_edge::ContainerFlowEdgeMode;
use crate::system::container::network::{CONTAINER_BRIDGE_MAX_SUFFIX_LEN, CONTAINER_BRIDGE_PREFIX};

fn is_valid_container_bridge_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(CONTAINER_BRIDGE_PREFIX) else {
        return false;
    };
    if suffix.is_empty() || suffix.len() > CONTAINER_BRIDGE_MAX_SUFFIX_LEN {
        return false;
    }
    suffix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_container_name(name: &str) -> bool {
    const HOSTNAME_MAX_BYTES: usize = 64;
    !name.is_empty()
        && name.len() <= HOSTNAME_MAX_BYTES
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !name.starts_with('-')
        && !name.starts_with('.')
        && !name.ends_with('-')
        && !name.ends_with('.')
}

fn is_valid_mac(mac: &str) -> bool {
    let mut parts = mac.split(':');
    let mut bytes = [0u8; 6];
    let mut count = 0;
    for part in &mut parts {
        if count >= 6 || part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(byte) = u8::from_str_radix(part, 16) else {
            return false;
        };
        bytes[count] = byte;
        count += 1;
    }
    count == 6 && bytes != [0u8; 6] && (bytes[0] & 1) == 0
}

fn is_valid_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_loopback()
}

fn is_valid_bridge_gateway(ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 || prefix > 32 || !is_valid_unicast_ipv4(ip) {
        return false;
    }
    if prefix <= 30 {
        let mask = !0u32 << (32 - prefix);
        let ip_u32 = u32::from(ip);
        let net_u32 = ip_u32 & mask;
        let bcast_u32 = net_u32 | !mask;
        if ip_u32 == net_u32 || ip_u32 == bcast_u32 {
            return false;
        }
    }
    true
}

impl ValidatableConfig for ContainerNetwork {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.name.trim().is_empty() {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if !is_valid_container_bridge_name(&self.bridge_name)
            || !crate::domain::lan::network::is_valid_member_name(&self.bridge_name)
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        let Ok(gateway) = self.gateway.parse::<Ipv4Addr>() else {
            return Err(ContainerApiError::InvalidConfig.into());
        };
        if !is_valid_bridge_gateway(gateway, self.prefix) {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        Ok(())
    }
}

impl ValidatableConfig for Container {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if !is_valid_container_name(&self.config.name) || self.config.image.trim().is_empty() {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if let Some(ep) = &self.config.entrypoint
            && (ep.is_empty() || ep.iter().any(|s| s.is_empty()))
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        for key in self.config.env.keys() {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(ContainerApiError::InvalidConfig.into());
            }
        }
        let res = &self.config.resources;
        if let Some(mem) = res.memory_limit_bytes
            && mem == 0
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if let Some(swap) = res.memory_swap_bytes {
            if swap == 0 {
                return Err(ContainerApiError::InvalidConfig.into());
            }
            if let Some(mem) = res.memory_limit_bytes
                && swap < mem
            {
                return Err(ContainerApiError::InvalidConfig.into());
            }
        }
        if let Some(cpu) = res.cpu_quota_millicores
            && cpu == 0
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if let Some(pids) = res.pids_limit
            && pids <= 0
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if let Some(flow_edge) = &self.config.flow_edge
            && flow_edge.enable
        {
            if self.network_mode == ContainerNetworkMode::None {
                return Err(ContainerApiError::InvalidConfig.into());
            }
            if flow_edge.mode == ContainerFlowEdgeMode::Tproxy && flow_edge.server_port == 0 {
                return Err(ContainerApiError::InvalidConfig.into());
            }
        }
        let parsed_ipv4 = match &self.ipv4 {
            Some(ip) => match ip.parse::<Ipv4Addr>() {
                Ok(addr) if is_valid_unicast_ipv4(addr) => Some(addr),
                _ => return Err(ContainerApiError::InvalidConfig.into()),
            },
            None => None,
        };
        let parsed_host_ipv4 = match &self.host_ipv4 {
            Some(ip) => match ip.parse::<Ipv4Addr>() {
                Ok(addr) if is_valid_unicast_ipv4(addr) => Some(addr),
                _ => return Err(ContainerApiError::InvalidConfig.into()),
            },
            None => None,
        };
        if let Some(mac) = &self.mac
            && !is_valid_mac(mac)
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        match self.network_mode {
            ContainerNetworkMode::Bridge => {
                if self.network_id.is_none() {
                    return Err(ContainerApiError::NetworkIdRequired.into());
                }
                if self.host_ipv4.is_some() {
                    return Err(ContainerApiError::InvalidConfig.into());
                }
            }
            ContainerNetworkMode::Veth => {
                if self.network_id.is_some() {
                    return Err(ContainerApiError::NetworkIdNotAllowed.into());
                }
                if let (Some(c_ip), Some(h_ip)) = (parsed_ipv4, parsed_host_ipv4)
                    && c_ip == h_ip
                {
                    return Err(ContainerApiError::InvalidConfig.into());
                }
            }
            ContainerNetworkMode::None => {
                if self.network_id.is_some() {
                    return Err(ContainerApiError::NetworkIdNotAllowed.into());
                }
                if self.ipv4.is_some() || self.host_ipv4.is_some() || self.mac.is_some() {
                    return Err(ContainerApiError::InvalidConfig.into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::container::{
        Container, ContainerConfig, ContainerFlowEdgeConfig, ContainerFlowEdgeMode,
    };

    fn container(
        network_mode: ContainerNetworkMode,
        flow_edge: Option<ContainerFlowEdgeConfig>,
    ) -> Container {
        Container {
            id: uuid::Uuid::new_v4(),
            enable: true,
            config: ContainerConfig {
                name: "edge".to_string(),
                image: "docker.io/library/busybox:latest".to_string(),
                flow_edge,
                ..Default::default()
            },
            network_mode,
            network_id: None,
            ipv4: None,
            host_ipv4: None,
            mac: None,
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[test]
    fn legacy_config_without_flow_edge_deserializes() {
        let config: ContainerConfig =
            serde_json::from_value(serde_json::json!({"name": "c", "image": "img"})).unwrap();
        assert!(config.flow_edge.is_none());
    }

    #[test]
    fn flow_edge_config_defaults() {
        let config: ContainerFlowEdgeConfig =
            serde_json::from_value(serde_json::json!({"enable": true})).unwrap();
        assert_eq!(config.mode, ContainerFlowEdgeMode::Tproxy);
        assert_eq!(config.server_addr, Ipv4Addr::UNSPECIFIED);
        assert_eq!(config.server_addr_v6, std::net::Ipv6Addr::UNSPECIFIED);
        assert_eq!(config.server_port, 12345);
        assert!(!config.enable_icmp_passthrough);
        assert_eq!(config.icmp_mark_value, 2);
    }

    #[test]
    fn flow_edge_requires_network_and_port() {
        let enabled = ContainerFlowEdgeConfig { enable: true, ..Default::default() };
        assert!(container(ContainerNetworkMode::None, Some(enabled.clone())).validate().is_err());
        assert!(container(ContainerNetworkMode::Veth, Some(enabled.clone())).validate().is_ok());

        let zero_port =
            ContainerFlowEdgeConfig { enable: true, server_port: 0, ..Default::default() };
        assert!(container(ContainerNetworkMode::Veth, Some(zero_port)).validate().is_err());

        let multiple_tproxy = ContainerFlowEdgeConfig {
            enable: true,
            mode: ContainerFlowEdgeMode::MultipleTproxy,
            server_port: 0,
            ..Default::default()
        };
        assert!(container(ContainerNetworkMode::Veth, Some(multiple_tproxy)).validate().is_ok());

        let route_mode = ContainerFlowEdgeConfig {
            enable: true,
            mode: ContainerFlowEdgeMode::Route,
            server_port: 0,
            ..Default::default()
        };
        assert!(container(ContainerNetworkMode::Veth, Some(route_mode)).validate().is_ok());
    }
}
