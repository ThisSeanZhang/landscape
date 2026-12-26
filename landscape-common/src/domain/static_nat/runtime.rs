use std::net::{Ipv4Addr, Ipv6Addr};

use super::config::StaticMapPair;
use super::config6::StaticNat6PortConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticNat4MappingRuntimeConfig {
    pub mapping_pair_ports: Vec<StaticMapPair>,
    pub lan_ipv4: Ipv4Addr,
    pub l4_protocols: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticNat6MappingRuntimeConfig {
    pub port_config: StaticNat6PortConfig,
    pub lan_ipv6: Ipv6Addr,
    pub l4_protocols: Vec<u8>,
}
