//! Health-check section runner: probes every target in parallel through
//! the link's own iface and source address, feeds the debounced evaluator
//! and pushes snapshots to the route service. Section status mirrors the
//! checker lifecycle only; the verdict lives in the route service.

use landscape_common::domain::ddns::IpFamily;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::future::join_all;
use landscape_common::domain::wan::link::{HealthCheckRuntime, HealthProbeStatus};
use landscape_common::domain::wan::link::{
    HealthEvaluator, LinkStateHandle, RuntimeWanHealthProbe, RuntimeWanLinkHealthCheckConfig,
    SessionIface, TargetProbe, WanLinkHealthInfo, WanLinkHealthState, swap_if_changed,
};
use landscape_common::route::RouteOwner;
use landscape_common::service::{ServiceHandle, ServiceStatus};
use uuid::Uuid;

use crate::sys_service::route::IpRouteService;

use super::probe::WanHealthProbe;

/// Consecutive all-error ("blind") rounds tolerated before the section
/// fails itself instead of judging the link.
const HEALTH_BLIND_ROUNDS: u32 = 3;

/// What one probe round produced for the runner.
#[derive(Debug)]
enum RoundOutcome {
    /// Link evidence from the targets that could be probed; locally
    /// errored targets are excluded. Always non-empty, guaranteed by the
    /// caller's empty-targets guard.
    Evidence(Vec<TargetProbe>),
    /// Every target failed locally; no link verdict can be drawn.
    Blind { errored: usize },
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    family: IpFamily,
    link_id: Uuid,
    chain_id: u16,
    iface: SessionIface,
    link_state: LinkStateHandle,
    config: RuntimeWanLinkHealthCheckConfig,
    service_status: ServiceHandle,
    probe: Arc<dyn WanHealthProbe>,
    route_service: IpRouteService,
    runtime: Arc<ArcSwap<HealthCheckRuntime>>,
) {
    let stop = service_status.stop_token();

    let snapshot = link_state.snapshot();
    let src = match family {
        IpFamily::Ipv4 => snapshot.session.v4_ip(),
        IpFamily::Ipv6 => snapshot.session.wan_v6_addr.map(IpAddr::V6),
    };
    let Some(src) = src else {
        service_status.just_change_status(ServiceStatus::Stop);
        swap_if_changed(&runtime, HealthCheckRuntime::Stopped);
        return;
    };
    let RuntimeWanHealthProbe::Icmp { mut targets, probe_gateway } = config.probe;
    targets.retain(|ip| ip.is_ipv4() == src.is_ipv4());
    let mut evaluator = HealthEvaluator::new(
        link_id,
        config.failure_threshold,
        config.recovery_threshold,
        config.reliability,
    );

    // Silent init push (Unknown -> Unknown never broadcasts).
    route_service.update_family_health(family, evaluator.info().clone()).await;

    service_status.just_change_status(ServiceStatus::Running);
    swap_if_changed(
        &runtime,
        HealthCheckRuntime::Running {
            state: evaluator.info().state,
            rtt_ewma_ms: evaluator.info().rtt_ewma_ms,
            probes: targets
                .iter()
                .map(|target| HealthProbeStatus { target: *target, rtt_ms: None })
                .collect(),
        },
    );

    let mut ticker = tokio::time::interval(Duration::from_secs(config.interval_secs.max(1).into()));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut blind_rounds: u32 = 0;
    let mut failed = false;

    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = ticker.tick() => {
                let round_targets = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    targets = round_targets(&route_service, family, link_id, &targets, probe_gateway) => targets,
                };
                if round_targets.is_empty() {
                    route_service.clear_family_health(family, link_id).await;
                    blind_rounds = 0;
                    evaluator = HealthEvaluator::new(link_id,config.failure_threshold,config.recovery_threshold,config.reliability);
                    publish_round(&runtime, evaluator.info(), &[], None);
                    continue;
                }
                // A blocking ICMP worker can finish in the background. Do not
                // hold the session gate or publish its result after cancellation.
                let outcome = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    result = probe_round(&probe, &iface, src, chain_id, &round_targets, config.timeout_ms) => result,
                };
                match outcome {
                    RoundOutcome::Evidence(results) => {
                        blind_rounds = 0;
                        if let Some(transition) = evaluator.apply_round(&results) {
                            match transition.to {
                                WanLinkHealthState::Healthy => tracing::info!(
                                    iface = %iface.iface_name,
                                    link = %link_id,
                                    rtt_ewma_ms = evaluator.info().rtt_ewma_ms,
                                    "health-check: link is healthy"
                                ),
                                WanLinkHealthState::Unhealthy => tracing::warn!(
                                    iface = %iface.iface_name,
                                    link = %link_id,
                                    consecutive_failures = evaluator.info().consecutive_failures,
                                    "health-check: link judged unhealthy"
                                ),
                                WanLinkHealthState::Unknown => {}
                            }
                        }
                        route_service.update_family_health(family, evaluator.info().clone()).await;
                        publish_round(
                            &runtime,
                            evaluator.info(),
                            &round_targets,
                            Some(&results),
                        );
                    }
                    RoundOutcome::Blind { errored } => {
                        blind_rounds += 1;
                        if blind_rounds >= HEALTH_BLIND_ROUNDS {
                            tracing::error!(
                                iface = %iface.iface_name,
                                link = %link_id,
                                blind_rounds,
                                errored,
                                "health-check: probing is broken locally, failing the section"
                            );
                            failed = true;
                            break;
                        }
                        publish_round(&runtime, evaluator.info(), &round_targets, None);
                    }
                }
            }
        }
    }

    route_service.clear_family_health(family, link_id).await;
    service_status.just_change_status(if failed {
        ServiceStatus::Failed
    } else {
        ServiceStatus::Stop
    });
    swap_if_changed(&runtime, HealthCheckRuntime::Stopped);
}

fn publish_round(
    runtime: &Arc<ArcSwap<HealthCheckRuntime>>,
    info: &WanLinkHealthInfo,
    attempted: &[IpAddr],
    evidence: Option<&Vec<TargetProbe>>,
) {
    let probes = attempted
        .iter()
        .map(|target| HealthProbeStatus {
            target: *target,
            rtt_ms: evidence.and_then(|ev| {
                ev.iter()
                    .find(|p| p.target == *target)
                    .and_then(|p| p.rtt.map(|rtt| rtt.as_millis() as u64))
            }),
        })
        .collect();
    swap_if_changed(
        runtime,
        HealthCheckRuntime::Running {
            state: info.state,
            rtt_ewma_ms: info.rtt_ewma_ms,
            probes,
        },
    );
}

/// The round's target list: configured targets plus the link's current
/// gateway (re-resolved every round; it may change without an epoch bump).
async fn round_targets(
    route_service: &IpRouteService,
    family: IpFamily,
    link_id: Uuid,
    targets: &[IpAddr],
    probe_gateway: bool,
) -> Vec<IpAddr> {
    let mut round = targets.to_vec();
    if !probe_gateway {
        return round;
    }
    let owner = RouteOwner::Link(link_id);
    let gateway = match family {
        IpFamily::Ipv4 => route_service.get_ipv4_wan_route(&owner).await,
        IpFamily::Ipv6 => route_service.get_ipv6_wan_route(&owner).await,
    }
    .map(|info| info.gateway_ip);
    if let Some(gateway) = gateway
        && !gateway.is_unspecified()
        && !round.contains(&gateway)
    {
        round.push(gateway);
    }
    round
}

/// Fan out one probe per target concurrently; a round lasts as long as its
/// slowest probe, independent of the target count.
async fn probe_round(
    probe: &Arc<dyn WanHealthProbe>,
    iface: &SessionIface,
    src: IpAddr,
    chain_id: u16,
    targets: &[IpAddr],
    timeout_ms: u16,
) -> RoundOutcome {
    let timeout = Duration::from_millis(timeout_ms.into());
    let rounds = join_all(targets.iter().map(|&target| {
        let probe = probe.clone();
        let dev = &iface.iface_name;
        async move {
            let outcome = match (src,target) {
                (IpAddr::V4(src), IpAddr::V4(target)) => probe.ping_v4(dev, src, chain_id, target, timeout).await,
                (IpAddr::V6(src), IpAddr::V6(target)) => {
                    let src = if target.is_unicast_link_local() {
                        iface.v6_linklocal.unwrap_or(src)
                    } else {src};
                    probe.ping_v6(dev, iface.ifindex, src, chain_id, target, timeout).await
                }
                _ => return None,
            };
            match outcome {
                Ok(rtt) => Some(TargetProbe { target, rtt }),
                Err(err) => {
                    tracing::warn!(iface = %dev, chain_id, target = %target, error = %err, "health-check probe error");
                    None
                }
            }
        }
    }))
    .await;

    let mut errored = 0;
    let mut evidence = Vec::with_capacity(rounds.len());
    for probe in rounds {
        match probe {
            Some(target_probe) => evidence.push(target_probe),
            None => errored += 1,
        }
    }
    if evidence.is_empty() {
        RoundOutcome::Blind { errored }
    } else {
        RoundOutcome::Evidence(evidence)
    }
}
