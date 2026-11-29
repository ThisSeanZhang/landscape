//! Flow-config → WAN target selector join.
//!
//! The flow side owns the configs and pushes them in via
//! [`IpRouteService::sync_flow_wan_targets`] after config changes and on
//! every [`WanRouteEvent`](super::WanRouteEvent); the join itself lives here
//! next to the WAN state it reads.

use std::collections::HashMap;

use landscape_common::{
    config::FlowId,
    flow::{
        FlowTarget,
        config::{FlowBalanceMode, FlowConfig},
    },
    sys_service::route_service::{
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

pub(super) fn collect_target_refresh_result(
    flow_configs: &[FlowConfig],
    wan_infos: &WanRoutesByOwner,
    link_healths: &LinkHealths,
) -> HashMap<FlowId, Vec<WanTargetCandidate>> {
    let mut result = HashMap::new();

    for flow_config in flow_configs {
        let targets = if flow_config.enable {
            let resolved: Vec<(RouteOwner, WanRouteTarget, u32)> = flow_config
                .flow_targets
                .iter()
                .filter_map(|target| {
                    let owner = route_owner_of(&target.target);
                    wan_infos.get(&owner).cloned().map(|route| (owner, route, target.weight))
                })
                .collect();
            filter_healthy_flow_targets(flow_config.flow_id, resolved, link_healths)
                .into_iter()
                .map(|(route, weight)| WanTargetCandidate::from_target(&route, weight))
                .collect()
        } else {
            Vec::new()
        };

        result.insert(flow_config.flow_id, targets);
    }

    result
}

fn warn_fully_unresolved_flows(
    flow_configs: &[FlowConfig],
    ipv4_result: &HashMap<FlowId, Vec<WanTargetCandidate>>,
    ipv6_result: &HashMap<FlowId, Vec<WanTargetCandidate>>,
) {
    for flow_config in flow_configs {
        if !flow_config.enable || flow_config.flow_targets.is_empty() {
            continue;
        }
        let unresolved = |result: &HashMap<FlowId, Vec<_>>| {
            result.get(&flow_config.flow_id).is_none_or(|t| t.is_empty())
        };
        if unresolved(ipv4_result) && unresolved(ipv6_result) {
            tracing::warn!(
                flow_id = flow_config.flow_id,
                "flow targets resolve to no WAN route in either address family; the flow's traffic is dropped until its link returns"
            );
        }
    }
}

impl IpRouteService {
    /// Recompute the per-flow WAN target selectors for `flow_configs` against
    /// the current WAN route and link-health state and sync them into the eBPF
    /// maps in one batch.
    pub async fn sync_flow_wan_targets(&self, flow_configs: &[FlowConfig]) {
        let _sync_guard = self.flow_target_sync_lock.lock().await;
        let ipv4_wan_infos = self.clone_ipv4_wan_infos().await;
        let ipv6_wan_infos = self.clone_ipv6_wan_infos().await;
        let link_healths = self.clone_link_healths().await;

        let ipv4_result =
            collect_target_refresh_result(flow_configs, &ipv4_wan_infos, &link_healths);
        let ipv6_result =
            collect_target_refresh_result(flow_configs, &ipv6_wan_infos, &link_healths);

        warn_fully_unresolved_flows(flow_configs, &ipv4_result, &ipv6_result);

        let balance_modes: HashMap<FlowId, FlowBalanceMode> = flow_configs
            .iter()
            .map(|cfg| {
                let mode = if cfg.enable { cfg.balance_mode } else { FlowBalanceMode::DstIp };
                (cfg.flow_id, mode)
            })
            .collect();

        let batch = WanTargetBatch::new(
            ipv4_result
                .into_iter()
                .map(|(flow_id, candidates)| {
                    let mode = balance_modes.get(&flow_id).copied().unwrap_or_default();
                    FlowWanTargets::with_mode(flow_id, mode, candidates)
                })
                .collect(),
            ipv6_result
                .into_iter()
                .map(|(flow_id, candidates)| {
                    let mode = balance_modes.get(&flow_id).copied().unwrap_or_default();
                    FlowWanTargets::with_mode(flow_id, mode, candidates)
                })
                .collect(),
        );
        match self.dataplane.replace_wan_targets(&batch).await {
            Ok(outcome) if outcome.needs_cache_invalidation() => {
                self.dataplane.invalidate_lan_cache();
            }
            Ok(_) => {}
            Err(error) => tracing::error!(error = %error, "sync flow WAN targets failed"),
        }
    }

    /// Drop both WAN target selectors of `flow_id` (e.g. after the flow config
    /// is deleted).
    pub async fn clear_flow_wan_targets(&self, flow_id: FlowId) {
        match self.dataplane.clear_wan_targets(flow_id).await {
            Ok(outcome) if outcome.needs_cache_invalidation() => {
                self.dataplane.invalidate_lan_cache();
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(flow_id, error = %error, "clear flow WAN targets failed");
            }
        }
    }
}
