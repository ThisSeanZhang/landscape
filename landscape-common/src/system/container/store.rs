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

fn is_valid_linux_ifname(name: &str) -> bool {
    const IFNAMSIZ: usize = 16;
    if name.is_empty() || name.len() >= IFNAMSIZ || name == "." || name == ".." {
        return false;
    }
    name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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
    let mut count = 0;
    for part in &mut parts {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        count += 1;
    }
    count == 6
}

impl ValidatableConfig for ContainerNetwork {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.name.trim().is_empty() {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if !is_valid_linux_ifname(&self.bridge_name) {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if self.gateway.parse::<Ipv4Addr>().is_err() {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if self.prefix == 0 || self.prefix > 32 {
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
        if let Some(ip) = &self.ipv4
            && ip.parse::<Ipv4Addr>().is_err()
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if let Some(ip) = &self.host_ipv4
            && ip.parse::<Ipv4Addr>().is_err()
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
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
