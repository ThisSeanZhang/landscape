//! System route table sync: push LAN prefixes and per-flow WAN target
//! selectors into the eBPF route maps, sync the kernel default route, and
//! invalidate verdict caches.

use std::fmt;

use crate::database::FlowId;
use crate::domain::flow::config::FlowBalanceMode;

use super::{LanRouteInfo, RouteTargetInfo, WanRouteTarget};

/// Dataplane view of one weighted WAN candidate. The address family is
/// carried by the containing [`WanTargetBatch`] list (v4 vs. v6); diagnostic
/// fields such as the interface name stay in the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanTargetCandidate {
    pub ifindex: u32,
    pub link_chain_id: u16,
    pub has_mac: bool,
    pub is_docker: bool,
    pub weight: u32,
}

impl WanTargetCandidate {
    pub fn from_target(target: &WanRouteTarget, weight: u32) -> Self {
        Self {
            ifindex: target.info.ifindex,
            link_chain_id: target.link_chain_id,
            has_mac: target.info.mac.is_some(),
            is_docker: target.info.is_docker,
            weight,
        }
    }
}

/// All weighted candidates for one flow in a single address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowWanTargets {
    pub flow_id: FlowId,
    pub balance_mode: FlowBalanceMode,
    pub candidates: Vec<WanTargetCandidate>,
}

impl FlowWanTargets {
    pub fn new(flow_id: FlowId, candidates: Vec<WanTargetCandidate>) -> Self {
        Self {
            flow_id,
            balance_mode: FlowBalanceMode::DstIp,
            candidates,
        }
    }

    pub fn with_mode(
        flow_id: FlowId,
        balance_mode: FlowBalanceMode,
        candidates: Vec<WanTargetCandidate>,
    ) -> Self {
        Self { flow_id, balance_mode, candidates }
    }

    pub fn clear(flow_id: FlowId) -> Self {
        Self {
            flow_id,
            balance_mode: FlowBalanceMode::DstIp,
            candidates: Vec::new(),
        }
    }
}

/// One publish request across both address families.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WanTargetBatch {
    pub v4: Vec<FlowWanTargets>,
    pub v6: Vec<FlowWanTargets>,
}

impl WanTargetBatch {
    pub fn new(v4: Vec<FlowWanTargets>, v6: Vec<FlowWanTargets>) -> Self {
        Self { v4, v6 }
    }

    pub fn clear(flow_id: FlowId) -> Self {
        Self {
            v4: vec![FlowWanTargets::clear(flow_id)],
            v6: vec![FlowWanTargets::clear(flow_id)],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// Result of publishing a [`WanTargetBatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Active zone and balance mode already match the batch.
    Unchanged,
    /// Selector zone was flipped because cumulative weight cuts changed while
    /// the active target set and balance mode stayed identical; existing
    /// cached flows may remain pinned.
    WeightsChanged,
    /// Active target membership/attributes, emptiness, or balance mode
    /// changed; cached LAN verdicts must be invalidated.
    TargetsChanged,
}

impl PublishOutcome {
    pub const fn changed(self) -> bool {
        !matches!(self, Self::Unchanged)
    }

    pub const fn needs_cache_invalidation(self) -> bool {
        matches!(self, Self::TargetsChanged)
    }

    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::TargetsChanged, _) | (_, Self::TargetsChanged) => Self::TargetsChanged,
            (Self::WeightsChanged, _) | (_, Self::WeightsChanged) => Self::WeightsChanged,
            (Self::Unchanged, Self::Unchanged) => Self::Unchanged,
        }
    }
}

/// Dataplane failure while opening maps or writing selectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishError(String);

impl PublishError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PublishError {}

/// eBPF capability for the IP route service.
#[async_trait::async_trait]
pub trait RouteTableDataplane: Send + Sync {
    /// Add or update a LAN route entry (also invalidates the LAN
    /// verdict cache when the entry changes).
    fn add_lan_route(&self, info: LanRouteInfo);

    /// Remove a LAN route entry.
    fn del_lan_route(&self, info: LanRouteInfo);

    /// Replace each listed flow's WAN target selector atomically. An empty
    /// target list clears that flow; flows not listed are left unchanged.
    /// The batch itself is not atomic across flows.
    async fn replace_wan_targets(
        &self,
        batch: &WanTargetBatch,
    ) -> Result<PublishOutcome, PublishError>;

    /// Drop both WAN target selectors of `flow_id`.
    async fn clear_wan_targets(&self, flow_id: FlowId) -> Result<PublishOutcome, PublishError> {
        self.replace_wan_targets(&WanTargetBatch::clear(flow_id)).await
    }

    /// Replace the kernel IPv4 default route with the weighted nexthops
    /// derived from the WAN route state; an empty slice leaves the kernel
    /// default route untouched (landscape never deletes a route it may not
    /// own). Returns `false` when the sync failed and should be retried.
    async fn sync_kernel_default_ipv4(&self, nexthops: &[RouteTargetInfo]) -> bool;

    /// Report a confirmed absence of an IPv4 default in the main table.
    /// Unknown state (including a failed inspection) must not trigger a write.
    async fn kernel_default_ipv4_missing(&self) -> bool {
        false
    }

    /// Replace the kernel IPv6 default route with the weighted nexthops
    /// derived from the WAN route state; an empty slice leaves the kernel
    /// default route untouched. Returns `false` when the sync failed and
    /// should be retried.
    async fn sync_kernel_default_ipv6(&self, nexthops: &[RouteTargetInfo]) -> bool;

    /// Synchronize per-WAN-link kernel IPv4 policy routes (`ip rule` +
    /// dedicated routing table) used by `SkipRoute`-marked local sockets
    /// such as WAN health-check probes. Unlike `sync_kernel_default_ipv4`, an
    /// empty slice cleans up stale managed policy rules and tables. Returns
    /// `false` when any update failed and should be retried.
    async fn sync_kernel_wan_policy_ipv4(&self, targets: &[WanRouteTarget]) -> bool {
        let _ = targets;
        true
    }

    /// Recreate the LAN verdict-cache inner maps (invalidate all cached
    /// verdicts).
    fn invalidate_lan_cache(&self);
}

/// No-op implementation for tests.
pub struct NoopRouteTableDataplane;

#[async_trait::async_trait]
impl RouteTableDataplane for NoopRouteTableDataplane {
    fn add_lan_route(&self, _info: LanRouteInfo) {}

    fn del_lan_route(&self, _info: LanRouteInfo) {}

    async fn replace_wan_targets(
        &self,
        _batch: &WanTargetBatch,
    ) -> Result<PublishOutcome, PublishError> {
        Ok(PublishOutcome::Unchanged)
    }

    async fn sync_kernel_default_ipv4(&self, _nexthops: &[RouteTargetInfo]) -> bool {
        true
    }

    async fn sync_kernel_default_ipv6(&self, _nexthops: &[RouteTargetInfo]) -> bool {
        true
    }

    async fn sync_kernel_wan_policy_ipv4(&self, _targets: &[WanRouteTarget]) -> bool {
        true
    }

    fn invalidate_lan_cache(&self) {}
}
