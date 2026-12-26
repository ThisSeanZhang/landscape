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
    /// Optional human-friendly display name (supports non-ASCII / Unicode).
    /// When absent or empty, UI falls back to `config.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub display_name: Option<String>,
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

impl Container {
    /// Preferred display label for UI/references: non-empty `display_name`,
    /// falling back to the technical container name (`config.name`).
    pub fn display_label(&self) -> &str {
        self.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.name)
    }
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
        if let Some(display) = self.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && (display.chars().count() > 64 || display.chars().any(|c| c.is_control()))
        {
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
        if let Some(hostname) =
            self.config.hostname.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            let valid = hostname.len() <= 64
                && hostname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                && !hostname.starts_with('-')
                && !hostname.starts_with('.')
                && !hostname.ends_with('-')
                && !hostname.ends_with('.');
            if !valid {
                return Err(ContainerApiError::InvalidConfig.into());
            }
        }
        if let Some(wd) =
            self.config.working_dir.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && normalize_absolute_path(wd, "working_dir").is_err()
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if let Some(shm) = self.config.shm_size_bytes
            && !(MIN_TMPFS_BYTES..=MAX_TMPFS_BYTES).contains(&shm)
        {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        validate_mounts(&self.config).map_err(|_| ContainerApiError::InvalidConfig)?;
        for tmpfs in &self.config.tmpfs {
            if let Some(size) = tmpfs.size_bytes
                && !(MIN_TMPFS_BYTES..=MAX_TMPFS_BYTES).contains(&size)
            {
                return Err(ContainerApiError::InvalidConfig.into());
            }
            if let Some(mode) = tmpfs.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let valid_mode = (3..=4).contains(&mode.len())
                    && mode.bytes().all(|b| (b'0'..=b'7').contains(&b));
                if !valid_mode {
                    return Err(ContainerApiError::InvalidConfig.into());
                }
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

const MIN_TMPFS_BYTES: u64 = 4096;
const MAX_TMPFS_BYTES: u64 = 16 * 1024 * 1024 * 1024;

use std::path::{Component, Path, PathBuf};

pub fn normalize_absolute_path(raw: &str, kind: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.contains('\0')
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(format!("invalid bind mount {kind}: {raw:?}"));
    }
    Ok(path.components().collect())
}

pub fn validate_mount_target(target: &str) -> Result<PathBuf, String> {
    let path = normalize_absolute_path(target, "target")?;
    if matches!(
        path.to_str(),
        Some("/" | "/proc" | "/sys" | "/dev" | "/dev/pts" | "/dev/shm" | "/sys/fs/cgroup")
    ) {
        return Err(format!("refusing mount shadowing protected path: {target:?}"));
    }
    Ok(path)
}

pub fn validate_mounts(config: &super::ContainerConfig) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for mount in &config.mounts {
        normalize_absolute_path(&mount.source, "source")?;
    }
    for target in
        config.mounts.iter().map(|m| &m.target).chain(config.tmpfs.iter().map(|m| &m.target))
    {
        if !seen.insert(validate_mount_target(target)?) {
            return Err(format!("duplicate mount destination: {target:?}"));
        }
    }
    Ok(())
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
            display_name: None,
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

    #[test]
    fn rejects_invalid_and_duplicate_mounts() {
        use crate::system::container::{MountSpec, TmpfsMountSpec};
        let mut item = container(ContainerNetworkMode::None, None);
        item.config.mounts.push(MountSpec {
            source: "/data".into(),
            target: "/app/./data".into(),
            readonly: false,
            create_source: false,
        });
        assert!(item.validate().is_ok());
        for source in ["relative", "/a/../b", "/a\0"] {
            item.config.mounts[0].source = source.into();
            assert!(item.validate().is_err());
        }
        item.config.mounts[0].source = "/data".into();
        item.config.mounts[0].target = "//dev/./shm".into();
        assert!(item.validate().is_err());
        item.config.mounts[0].target = "/app/./data".into();
        item.config.tmpfs.push(TmpfsMountSpec {
            target: "/app//data/".into(),
            size_bytes: None,
            mode: None,
            noexec: false,
        });
        assert!(item.validate().is_err());
        item.config.mounts.clear();
        item.config.tmpfs.push(item.config.tmpfs[0].clone());
        assert!(item.validate().is_err());
    }

    #[test]
    fn validates_runtime_hostname_working_dir_shm_and_tmpfs() {
        use crate::system::container::TmpfsMountSpec;

        let base = || container(ContainerNetworkMode::None, None);

        let mut bad_host = base();
        bad_host.config.hostname = Some("bad host!".to_string());
        assert!(bad_host.validate().is_err());

        let mut bad_wd = base();
        bad_wd.config.working_dir = Some("relative/dir".to_string());
        assert!(bad_wd.validate().is_err());

        let mut bad_shm = base();
        bad_shm.config.shm_size_bytes = Some(1024);
        assert!(bad_shm.validate().is_err());

        let mut bad_tmpfs_target = base();
        bad_tmpfs_target.config.tmpfs.push(TmpfsMountSpec {
            target: "/proc".to_string(),
            size_bytes: None,
            mode: None,
            noexec: false,
        });
        assert!(bad_tmpfs_target.validate().is_err());

        let mut bad_tmpfs_mode = base();
        bad_tmpfs_mode.config.tmpfs.push(TmpfsMountSpec {
            target: "/tmp".to_string(),
            size_bytes: Some(16 * 1024 * 1024),
            mode: Some("9999".to_string()),
            noexec: true,
        });
        assert!(bad_tmpfs_mode.validate().is_err());

        let mut good = base();
        good.config.hostname = Some("router-edge.local".to_string());
        good.config.working_dir = Some("/app".to_string());
        good.config.shm_size_bytes = Some(64 * 1024 * 1024);
        good.config.tmpfs.push(TmpfsMountSpec {
            target: "/tmp".to_string(),
            size_bytes: Some(32 * 1024 * 1024),
            mode: Some("1777".to_string()),
            noexec: true,
        });
        assert!(good.validate().is_ok());
    }
}
