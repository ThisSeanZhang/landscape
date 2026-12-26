use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::domain::gateway::{HealthCheckConfig, HttpUpstreamTarget, LoadBalanceMethod};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::routes::{CompiledUpstream, HealthEndpoint, SharedGatewayRoutes};

/// Probes publish a sorted snapshot only on transitions. A selection sees the
/// same set for counting and picking, even if a probe completes between them.
#[derive(Clone, Default)]
pub(crate) struct GatewayHealth(Arc<ArcSwap<Vec<Arc<HealthEndpoint>>>>);

fn endpoint_key(endpoint: &HealthEndpoint) -> (u16, &str, u64, u64, u32, u32) {
    let HealthCheckConfig {
        interval_secs,
        timeout_secs,
        unhealthy_threshold,
        healthy_threshold,
    } = endpoint.policy;
    (
        endpoint.port,
        &endpoint.address,
        interval_secs,
        timeout_secs,
        unhealthy_threshold,
        healthy_threshold,
    )
}

fn find_endpoint(failed: &[Arc<HealthEndpoint>], key: &HealthEndpoint) -> Result<usize, usize> {
    let key = endpoint_key(key);
    failed.binary_search_by(|endpoint| endpoint_key(endpoint).cmp(&key))
}

impl GatewayHealth {
    pub fn select<'a>(
        &self,
        upstream: &'a CompiledUpstream,
        seed: u64,
    ) -> Option<&'a HttpUpstreamTarget> {
        let targets = upstream.targets.iter();
        let method = &upstream.load_balance;
        if upstream.health_endpoints.is_empty() {
            return pick(targets, seed, method);
        }
        let failed = self.0.load();
        if failed.is_empty() {
            return pick(targets, seed, method);
        }
        let eligible = targets
            .zip(&upstream.health_endpoints)
            .filter_map(|(target, key)| find_endpoint(&failed, key).is_err().then_some(target));
        pick(eligible, seed, method)
    }

    fn set_available(&self, endpoint: &HealthEndpoint, available: bool) {
        self.0.rcu(|current| {
            let mut failed = current.as_ref().clone();
            match (find_endpoint(&failed, endpoint), available) {
                (Ok(i), true) => {
                    failed.remove(i);
                }
                (Err(i), false) => failed.insert(i, Arc::new(endpoint.clone())),
                _ => {}
            }
            failed
        });
    }

    pub async fn monitor(&self, routes: &SharedGatewayRoutes, cancel: &CancellationToken) {
        let mut changed = routes.subscribe();
        let mut workers: HashMap<HealthEndpoint, ProbeWorker> = HashMap::new();
        while !cancel.is_cancelled() {
            let desired: HashSet<_> = routes.load().health_endpoints();
            let mut active = HashMap::new();
            for endpoint in desired {
                let worker = workers
                    .remove(&endpoint)
                    .unwrap_or_else(|| ProbeWorker::start(endpoint.clone(), self.clone(), cancel));
                active.insert(endpoint, worker);
            }
            stop_workers(workers).await;
            workers = active;
            tokio::select! {
                _ = cancel.cancelled() => break,
                result = changed.changed() => if result.is_err() {break;},
            }
        }
        stop_workers(workers).await;
    }
}

fn pick<'a>(
    mut targets: impl Iterator<Item = &'a HttpUpstreamTarget> + Clone,
    seed: u64,
    method: &LoadBalanceMethod,
) -> Option<&'a HttpUpstreamTarget> {
    if !matches!(method, LoadBalanceMethod::Consistent) {
        let count = targets.clone().count();
        return targets.nth((seed as usize).checked_rem(count)?);
    }
    let total: u64 = targets.clone().map(|target| u64::from(target.weight)).sum();
    if total == 0 {
        return targets.next();
    }
    // Keep the historical hash assignment when the weight sum fits in u32.
    let hash = if u32::try_from(total).is_ok() { u64::from(seed as u32) } else { seed };
    let mut point = hash % total;
    for target in targets {
        let weight = u64::from(target.weight);
        if point < weight {
            return Some(target);
        }
        point -= weight;
    }
    None
}

struct ProbeWorker {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl ProbeWorker {
    fn start(endpoint: HealthEndpoint, health: GatewayHealth, parent: &CancellationToken) -> Self {
        let cancel = parent.child_token();
        let task = spawn_task(
            task_label::task::GATEWAY_HEALTH_PROBE,
            probe(endpoint, health, cancel.clone()),
        );
        Self { cancel, task }
    }
}

async fn stop_workers(workers: HashMap<HealthEndpoint, ProbeWorker>) {
    for worker in workers.values() {
        worker.cancel.cancel();
    }
    for worker in workers.into_values() {
        let _ = worker.task.await;
    }
}

async fn probe(endpoint: HealthEndpoint, health: GatewayHealth, stop: CancellationToken) {
    let policy = &endpoint.policy;
    let mut tick = tokio::time::interval(Duration::from_secs(policy.interval_secs));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut available = true;
    let mut successes = 0u32;
    let mut failures = 0u32;
    loop {
        tokio::select! { biased; _ = stop.cancelled() => break, _ = tick.tick() => {} }
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            result = crate::upstream::connect_tcp(&endpoint.address, endpoint.port, Duration::from_secs(policy.timeout_secs)) => result,
        };
        if result.is_ok() {
            failures = 0;
            successes = successes.saturating_add(1);
            if !available && successes >= policy.healthy_threshold {
                available = true;
                health.set_available(&endpoint, true);
            }
        } else {
            successes = 0;
            failures = failures.saturating_add(1);
            if available && failures >= policy.unhealthy_threshold {
                available = false;
                health.set_available(&endpoint, false);
            }
        }
    }
    // A later rule may reintroduce this endpoint with a fresh probe.
    if !available {
        health.set_available(&endpoint, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked_upstream(weights: &[u32]) -> CompiledUpstream {
        let targets: Vec<_> = weights
            .iter()
            .enumerate()
            .map(|(index, &weight)| HttpUpstreamTarget {
                address: "127.0.0.1".into(),
                port: 8000 + index as u16,
                weight,
                tls: false,
                skip_cert_verify: false,
            })
            .collect();
        let health_endpoints = targets
            .iter()
            .map(|target| HealthEndpoint {
                address: target.address.clone(),
                port: target.port,
                policy: HealthCheckConfig {
                    interval_secs: 1,
                    timeout_secs: 1,
                    unhealthy_threshold: 2,
                    healthy_threshold: 1,
                },
            })
            .collect();
        CompiledUpstream {
            targets,
            health_endpoints,
            load_balance: LoadBalanceMethod::RoundRobin,
            request_headers: vec![],
            header_conflict_mode: Default::default(),
            client_ip_headers: Default::default(),
        }
    }

    #[test]
    fn select_with_active_health_checks_tracks_failure_and_recovery() {
        let health = GatewayHealth::default();
        let upstream = checked_upstream(&[1, 1, 1, 1]);
        let endpoints = &upstream.health_endpoints;
        let mut other_policy = endpoints[0].clone();
        other_policy.policy.healthy_threshold += 1;
        health.set_available(&other_policy, false);
        health.set_available(&endpoints[1], false);
        health.set_available(&endpoints[3], false);

        let ports = [0, 1, 2, 3].map(|seed| health.select(&upstream, seed).unwrap().port);
        assert_eq!(ports, [8000, 8002, 8000, 8002]);
        health.set_available(&endpoints[0], false);
        health.set_available(&endpoints[2], false);
        assert!(health.select(&upstream, 0).is_none());
        health.set_available(&endpoints[0], true);
        assert_eq!(health.select(&upstream, 3).unwrap().port, 8000);
    }

    #[test]
    fn consistent_uses_only_healthy_weights_and_preserves_hash_width() {
        let health = GatewayHealth::default();
        let mut upstream = checked_upstream(&[u32::MAX, 1, 1]);
        upstream.load_balance = LoadBalanceMethod::Consistent;
        let high_bit = 1u64 << 32;
        assert_eq!(health.select(&upstream, high_bit).unwrap().port, 8002);
        health.set_available(&upstream.health_endpoints[0], false);
        upstream.targets[1].weight = 2;
        assert_eq!(health.select(&upstream, high_bit + 1).unwrap().port, 8001);
        assert_eq!(health.select(&upstream, 2).unwrap().port, 8002);
        upstream.targets[1].weight = 0;
        assert_eq!(health.select(&upstream, 0).unwrap().port, 8002);
        upstream.targets[2].weight = 0;
        assert_eq!(health.select(&upstream, 7).unwrap().port, 8001);
    }
}
