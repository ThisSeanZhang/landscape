//! Flow-config → WAN target selector join.
//!
//! The flow side owns the configs and pushes them in via
//! [`IpRouteService::sync_flow_wan_targets`] after config changes and on
//! every [`WanRouteEvent`](super::WanRouteEvent); the join itself lives here
//! next to the WAN state it reads.

use std::cmp::Reverse;

use landscape_common::{
    database::FlowId,
    domain::flow::{
        FlowTarget,
        config::{FlowBalanceMode, FlowConfig},
    },
    route::{
        RouteOwner, WanRouteTarget,
        dataplane::{FlowWanTargets, WanTargetBatch, WanTargetCandidate},
    },
};

use super::{
    IpRouteService, WanRoutesByOwner,
    health::{LinkHealths, is_owner_available},
};

fn route_owner_of(target: &FlowTarget) -> RouteOwner {
    match target {
        FlowTarget::Interface { link_id, .. } => RouteOwner::Link(*link_id),
        FlowTarget::Netns { container_name } => RouteOwner::Netns(container_name.clone()),
    }
}

fn filter_healthy_flow_targets(
    flow_id: FlowId,
    resolved: Vec<(RouteOwner, WanRouteTarget, u32)>,
    link_healths: &LinkHealths,
) -> Vec<(WanRouteTarget, u32)> {
    // Only filter unhealthy links when a flow has >= 2 resolved targets
    // (e.g. ECMP flows). Single-target isolated flows keep their resolved
    // target (never leaking to other WANs), and multi-target flows fail open
    // when every positive-weight target is Unhealthy so a probe target outage
    // cannot blackhole the entire flow.
    if resolved.len() >= 2 {
        let available: Vec<(WanRouteTarget, u32)> = resolved
            .iter()
            .filter(|(owner, _, _)| is_owner_available(link_healths, owner))
            .map(|(_, route, weight)| (route.clone(), *weight))
            .collect();
        if available.iter().any(|(_, weight)| *weight > 0) {
            if available.len() < resolved.len() {
                tracing::warn!(
                    flow_id,
                    total_targets = resolved.len(),
                    healthy_targets = available.len(),
                    "filtering unhealthy WAN link(s) from multi-target flow"
                );
            }
            return available;
        }
        tracing::warn!(
            flow_id,
            total_targets = resolved.len(),
            "all targets in flow are unhealthy; failing open with resolved targets"
        );
    }

    resolved.into_iter().map(|(_, route, weight)| (route, weight)).collect()
}

fn balanced_targets(
    flow: &FlowConfig,
    routes: &WanRoutesByOwner,
    healths: &LinkHealths,
) -> Vec<WanTargetCandidate> {
    let resolved = flow
        .flow_targets
        .iter()
        .filter_map(|target| {
            let owner = route_owner_of(&target.target);
            routes.get(&owner).cloned().map(|route| (owner, route, target.weight))
        })
        .collect();
    filter_healthy_flow_targets(flow.flow_id, resolved, healths)
        .into_iter()
        .map(|(route, weight)| WanTargetCandidate::from_target(&route, weight))
        .collect()
}

/// IPv4 leads. IPv6 follows its owner when available and can fail over by
/// itself without changing IPv4. Within each family, fail open if every
/// resolved owner is unhealthy. min_by_key keeps the first equal priority.
fn failover_targets(
    flow: &FlowConfig,
    v4: &WanRoutesByOwner,
    v6: &WanRoutesByOwner,
    healths: &LinkHealths,
) -> (Vec<WanTargetCandidate>, Vec<WanTargetCandidate>) {
    let choose = |routes: &WanRoutesByOwner, preferred: Option<&RouteOwner>| {
        flow.flow_targets
            .iter()
            .filter(|target| target.weight > 0)
            .filter_map(|target| {
                let owner = route_owner_of(&target.target);
                let route = routes.get(&owner)?;
                let available = is_owner_available(healths, &owner);
                let follows_v4 = preferred == Some(&owner);
                let rank = (available, follows_v4, target.weight);
                Some((rank, owner, WanTargetCandidate::from_target(route, 1)))
            })
            .min_by_key(|(rank, _, _)| Reverse(*rank))
    };
    let ipv4 = choose(v4, None);
    let ipv6 = choose(v6, ipv4.as_ref().map(|(_, owner, _)| owner));
    let single = |(_, _, candidate)| candidate;
    (ipv4.into_iter().map(single).collect(), ipv6.into_iter().map(single).collect())
}

pub(super) fn collect_target_batch(
    flow_configs: &[FlowConfig],
    v4: &WanRoutesByOwner,
    v6: &WanRoutesByOwner,
    healths: &LinkHealths,
) -> WanTargetBatch {
    let mut batch = WanTargetBatch::default();
    for flow in flow_configs {
        let id = flow.flow_id;
        if !flow.enable {
            batch.v4.push(FlowWanTargets::clear(id));
            batch.v6.push(FlowWanTargets::clear(id));
            continue;
        }
        let (ipv4, ipv6) = match flow.balance_mode {
            FlowBalanceMode::Failover => failover_targets(flow, v4, v6, healths),
            FlowBalanceMode::DstIp | FlowBalanceMode::FiveTuple => {
                (balanced_targets(flow, v4, healths), balanced_targets(flow, v6, healths))
            }
        };
        if !flow.flow_targets.is_empty() && ipv4.is_empty() && ipv6.is_empty() {
            tracing::warn!(flow_id = id, "flow has no eligible WAN route in either address family");
        }
        batch.v4.push(FlowWanTargets::with_mode(id, flow.balance_mode, ipv4));
        batch.v6.push(FlowWanTargets::with_mode(id, flow.balance_mode, ipv6));
    }
    batch
}

impl IpRouteService {
    /// Recompute the per-flow WAN target selectors for `flow_configs` against
    /// the current WAN route and link-health state and sync them into the eBPF
    /// maps in one batch.
    pub async fn sync_flow_wan_targets(&self, flow_configs: &[FlowConfig]) {
        let _sync_guard = self.flow_target_sync_lock.lock().await;
        let started = self.route_revisions();
        let ipv4_wan_infos = self.clone_ipv4_wan_infos().await;
        let ipv6_wan_infos = self.clone_ipv6_wan_infos().await;
        let link_healths = self.clone_link_healths().await;

        let batch =
            collect_target_batch(flow_configs, &ipv4_wan_infos, &ipv6_wan_infos, &link_healths);
        match self.dataplane.replace_wan_targets(&batch).await {
            Ok(outcome) => {
                if outcome.needs_cache_invalidation() {
                    self.dataplane.invalidate_lan_cache();
                }
                self.stage_flow_targets(&batch, Some(started));
            }
            Err(error) => tracing::error!(error = %error, "sync flow WAN targets failed"),
        }
    }

    /// Drop both WAN target selectors of `flow_id` (e.g. after the flow config
    /// is deleted).
    pub async fn clear_flow_wan_targets(&self, flow_id: FlowId) {
        let _sync_guard = self.flow_target_sync_lock.lock().await;
        match self.dataplane.clear_wan_targets(flow_id).await {
            Ok(outcome) => {
                if outcome.needs_cache_invalidation() {
                    self.dataplane.invalidate_lan_cache();
                }
                self.stage_flow_targets(&WanTargetBatch::clear(flow_id), None);
            }
            Err(error) => {
                tracing::error!(flow_id, error = %error, "clear flow WAN targets failed");
            }
        }
    }
}
