use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::domain::flow::{config::FlowBalanceMode, mark::FlowMark};
use crate::route::RouteTargetKind;

pub use super::api::{FlowMatchRequest, FlowVerdictRequest};

// ===== Step 1: Flow Match =====

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum FlowMatchSource {
    #[default]
    Default,
    Mac,
    Ipv4,
    Ipv6,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowMatchResult {
    /// Flow matched by exact MAC.
    pub flow_id_by_mac: Option<u32>,
    /// Legacy aggregate IP match result. When both IPv4 and IPv6 are provided,
    /// IPv4 is preferred over IPv6.
    pub flow_id_by_ip: Option<u32>,
    /// Flow matched by source IPv4.
    pub flow_id_by_ipv4: Option<u32>,
    /// Flow matched by source IPv6.
    pub flow_id_by_ipv6: Option<u32>,
    /// Legacy aggregate effective flow. When both IPv4 and IPv6 are provided,
    /// IPv4 is preferred over IPv6, then MAC, then default flow.
    pub effective_flow_id: u32,
    /// Effective flow for IPv4 traffic: IPv4 match first, then MAC, then default flow.
    pub effective_flow_id_v4: u32,
    /// Effective flow for IPv6 traffic: IPv6 match first, then MAC, then default flow.
    pub effective_flow_id_v6: u32,
    /// Legacy aggregate winner for `effective_flow_id`.
    #[serde(default)]
    pub effective_flow_source: FlowMatchSource,
    /// Winner for IPv4 traffic.
    #[serde(default)]
    pub effective_flow_source_v4: FlowMatchSource,
    /// Winner for IPv6 traffic.
    #[serde(default)]
    pub effective_flow_source_v6: FlowMatchSource,
}

// ===== Step 2: Flow Verdict =====

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum FlowVerdictSource {
    #[default]
    Default,
    IpRule,
    DnsRule,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowVerdictResult {
    pub verdicts: Vec<SingleVerdictResult>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LanRouteMatchKind {
    /// Destination matches the router's own LAN/WAN IP (delivered to local host stack).
    LocalHost,
    /// Destination matches a directly reachable LAN subnet.
    LanDirect,
    /// Destination matches a static next-hop LAN route.
    LanNextHop,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanRouteMatch {
    pub kind: LanRouteMatchKind,
    pub vid: Option<u16>,
    pub ifindex: u32,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub iface_name: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EgressTargetView {
    pub ifindex: u32,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub iface_name: Option<String>,
    pub kind: RouteTargetKind,
    pub link_chain_id: u16,
    /// Share of the 32-bit hash range in basis points (`0..=10000`, i.e. `0.00%..=100.00%`).
    pub weight_bps: u16,
    /// Whether deterministic simulation selected this target for the queried key.
    pub selected: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EgressTrace {
    /// Final target flow id after applying `KeepGoing` / `Direct` / `Redirect`.
    pub target_flow_id: u32,
    /// Active balance mode encoded in `rt4/6_flow_target_map[target_flow_id]`.
    pub balance_mode: FlowBalanceMode,
    /// Active candidate targets in the current selector zone. Empty means traffic is dropped.
    pub candidates: Vec<EgressTargetView>,
    /// Deterministically selected target when applicable (`DstIp` mode, single target,
    /// or `FiveTuple` mode with `src_ip` and `l4_proto` supplied).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub selected_target: Option<EgressTargetView>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RouteCacheLayer {
    L1,
    L2,
    WanPin,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CacheEntryView {
    pub layer: RouteCacheLayer,
    pub ifindex: u32,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub iface_name: Option<String>,
    pub kind: RouteTargetKind,
    pub link_chain_id: u16,
    pub mark_value: u32,
    pub consistent: bool,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub l4_proto: Option<u8>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub src_port: Option<u16>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub dst_port: Option<u16>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CacheTrace {
    /// Total matching active entries found across L1 / L2 / WanPin.
    pub total_entries: u32,
    /// Representative matching entries (capped for L2 aggregate scans).
    pub entries: Vec<CacheEntryView>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SingleVerdictResult {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub dst_ip: IpAddr,
    pub ip_rule_match: Option<FlowRuleMatchResult>,
    pub dns_rule_match: Option<FlowRuleMatchResult>,
    #[serde(default)]
    pub effective_rule_source: FlowVerdictSource,
    pub effective_mark: FlowMark,
    /// Mark value expected in route cache after runtime flow-id expansion.
    pub expected_cache_mark: u32,
    pub has_cache: bool,
    pub cached_mark: Option<u32>,
    pub cache_consistent: bool,
    /// Present when destination short-circuits via `rt4/6_lan_map` (local host or LAN route).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub lan_route: Option<LanRouteMatch>,
    /// Final WAN selector simulation (absent when short-circuited by `lan_route` or `Drop`).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub egress: Option<EgressTrace>,
    /// Detailed Arena route cache inspection across `L1`, `L2`, and `WanPin`.
    #[serde(default)]
    pub cache: CacheTrace,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowRuleMatchResult {
    pub mark: FlowMark,
    pub priority: u16,
}
