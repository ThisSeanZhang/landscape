//! Per-container flow-edge dataplane configuration.
//!
//! The native container service applies this configuration from the host:
//! it attaches the `tproxy_ingress` / `route_mode_ingress` TC programs to the
//! container namespace's `eth0` ingress and registers the container as a
//! `NativeContainer` WAN route target.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

fn default_server_addr() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

fn default_server_addr_v6() -> Ipv6Addr {
    Ipv6Addr::UNSPECIFIED
}

fn default_server_port() -> u16 {
    12345
}

fn default_icmp_mark_value() -> u32 {
    2
}

/// How the container edge handles packets redirected by the Flow dataplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerFlowEdgeMode {
    #[default]
    Tproxy,
    Route,
    MultipleTproxy,
}

/// Flow egress configuration for a native container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerFlowEdgeConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub mode: ContainerFlowEdgeMode,
    #[serde(default = "default_server_addr")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub server_addr: Ipv4Addr,
    #[serde(default = "default_server_addr_v6")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub server_addr_v6: Ipv6Addr,
    #[serde(default = "default_server_port")]
    pub server_port: u16,
    #[serde(default)]
    pub enable_icmp_passthrough: bool,
    #[serde(default = "default_icmp_mark_value")]
    pub icmp_mark_value: u32,
}

impl Default for ContainerFlowEdgeConfig {
    fn default() -> Self {
        Self {
            enable: false,
            mode: ContainerFlowEdgeMode::default(),
            server_addr: default_server_addr(),
            server_addr_v6: default_server_addr_v6(),
            server_port: default_server_port(),
            enable_icmp_passthrough: false,
            icmp_mark_value: default_icmp_mark_value(),
        }
    }
}
