use std::collections::{HashMap, HashSet};
use std::sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hickory_resolver::net::NetError;
use landscape_common::{
    domain::{dns::config::DnsUpstreamConfig, flow::mark::FLOW_ID_MASK},
    event::hub::AppliedRoutes,
};
use uuid::Uuid;

use crate::upstream::{LandscapeResolver, create_resolver};

/// Key under which resolvers are shared: the DNS mark (the SO_MARK applied to
/// upstream connections, i.e. the flow component plus the always-set reuse
/// port bit `0x8000`) plus the upstream server identity. The DNS mark never
/// encodes the rule action (Direct -> flow 0, Redirect -> target flow,
/// otherwise the owning flow), matching the legacy per-rule computation, so
/// rules with the same mark share one resolver instance and therefore one
/// connection pool to the upstream. Source-address binding lives on the
/// upstream config, so `upstream_id` already implies it and it needs no
/// separate key component.
type ResolverKey = (u32, Uuid);

/// All rules sharing a mark and upstream see a replacement together. The
/// handle stays stable across WAN changes, preserving valid cached answers.
#[derive(Debug)]
pub(crate) struct PooledResolver {
    flow_id: u32,
    upstream: DnsUpstreamConfig,
    active: ArcSwap<LandscapeResolver>,
    failure_log: FailureLog,
}

impl PooledResolver {
    pub(crate) fn current(&self) -> Arc<LandscapeResolver> {
        self.active.load_full()
    }

    /// Log a failed lookup of `domain` by one of the rules sharing this upstream.
    pub(crate) fn log_failure(&self, flow_id: u32, rule_id: Uuid, domain: &str, err: &NetError) {
        if let Some(suppressed) = self.failure_log.admit(Instant::now()) {
            tracing::error!(flow_id, %rule_id, upstream_id = %self.upstream.id, domain, %err, suppressed, "DNS resolution failed");
        }
    }
}

/// An unreachable upstream fails every query, so each one logs at most one
/// failure per interval.
const FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct FailureLog {
    created: Instant,
    /// Milliseconds after `created` from which the next failure is logged.
    next: AtomicU64,
    /// Failures skipped since the last logged one. Approximate under
    /// concurrent failures.
    suppressed: AtomicU64,
}

impl FailureLog {
    fn new(created: Instant) -> Self {
        Self {
            created,
            next: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Whether to log a failure happening `now`; returns the number skipped
    /// since the previous logged one.
    fn admit(&self, now: Instant) -> Option<u64> {
        let now = now.duration_since(self.created).as_millis() as u64;
        let next = self.next.load(Ordering::Relaxed);
        let following = now + FAILURE_LOG_INTERVAL.as_millis() as u64;
        // Losing the exchange means that a concurrent failure gets logged.
        if now < next
            || self
                .next
                .compare_exchange(next, following, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.suppressed.swap(0, Ordering::Relaxed))
    }
}

/// Index of resolvers shared across flows. Rules own their active resolver, so
/// removing the last rule releases its connections once in-flight queries finish.
#[derive(Debug, Default)]
pub struct ResolvePool {
    index: RwLock<ResolverIndex>,
}

#[derive(Debug, Default)]
struct ResolverIndex {
    resolvers: HashMap<ResolverKey, Weak<PooledResolver>>,
    // Rebuilding an upstream invalidates its lookup key before all rules
    // switch over. Keep observing every live generation if a refresh fails.
    subscribers: Vec<(u32, Weak<PooledResolver>)>,
    routes: AppliedRoutes,
}

impl ResolvePool {
    /// Returns the shared resolver for `(dns_mark, upstream)`, building it
    /// on first use. A failed build is never cached so a later retry can
    /// succeed; the caller skips the rule, matching the pre-pool behaviour.
    pub(crate) fn get_or_create(
        &self,
        flow_id: u32,
        dns_mark: u32,
        upstream: &DnsUpstreamConfig,
    ) -> Option<Arc<PooledResolver>> {
        let key = (dns_mark, upstream.id);
        if let Some(resolver) = self
            .index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .resolvers
            .get(&key)
            .and_then(Weak::upgrade)
        {
            return Some(resolver);
        }

        let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
        let ResolverIndex { resolvers, routes, subscribers } = &mut *index;
        if let Some(resolver) = resolvers.get(&key).and_then(Weak::upgrade) {
            return Some(resolver);
        }
        resolvers.retain(|_, resolver| resolver.strong_count() != 0);
        let resolver = Arc::new(PooledResolver {
            flow_id,
            upstream: upstream.clone(),
            active: ArcSwap::from_pointee(create_resolver(
                flow_id,
                dns_mark,
                upstream.clone(),
                routes,
            )?),
            failure_log: FailureLog::new(Instant::now()),
        });
        subscribers.retain(|(_, weak)| weak.strong_count() != 0);
        subscribers.push((dns_mark, Arc::downgrade(&resolver)));
        resolvers.insert(key, Arc::downgrade(&resolver));
        Some(resolver)
    }

    /// Only replace transports whose actual socket route changed. Direct and
    /// Redirect rules can share a mark across multiple owning flows.
    pub(crate) fn apply_routes(&self, routes: AppliedRoutes) -> usize {
        let live: Vec<_> = {
            let mut index = self.index.write().unwrap_or_else(|e| e.into_inner());
            let old = std::mem::replace(&mut index.routes, routes.clone());
            index
                .subscribers
                .iter()
                .filter_map(|(mark, weak)| {
                    let mark = *mark;
                    let resolver = weak.upgrade()?;
                    let id = mark & u32::from(FLOW_ID_MASK);
                    let changed = resolver.upstream.ips.iter().any(|ip| {
                        if ip.is_ipv4() {
                            old.ipv4.get(&id) != routes.ipv4.get(&id)
                        } else {
                            old.ipv6.get(&id) != routes.ipv6.get(&id)
                        }
                    });
                    changed.then_some((mark, resolver))
                })
                .collect()
        };
        // TLS configuration and warm-up must not run under the index lock.
        let mut restarted = 0;
        for (mark, resolver) in live {
            let upstream = &resolver.upstream;
            if let Some(next) = create_resolver(resolver.flow_id, mark, upstream.clone(), &routes) {
                resolver.active.store(Arc::new(next));
                restarted += 1;
            } else {
                tracing::warn!(upstream = %upstream.id, mark, "failed to restart DNS resolver, keeping previous resolver");
            }
        }
        restarted
    }

    /// Disallow reuse while installed rules retain their route subscriptions.
    pub(crate) fn invalidate(&self, upstream_ids: &HashSet<Uuid>) {
        if upstream_ids.is_empty() {
            return;
        }
        self.index
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .resolvers
            .retain(|(_, upstream_id), _| !upstream_ids.contains(upstream_id));
    }

    /// Test-only snapshot of the current pool keys.
    #[cfg(test)]
    pub(crate) fn keys(&self) -> Vec<(u32, Uuid)> {
        self.index.read().unwrap_or_else(|e| e.into_inner()).resolvers.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream() -> DnsUpstreamConfig {
        DnsUpstreamConfig::default()
    }

    #[test]
    fn repeated_failures_are_logged_once_per_interval() {
        let start = Instant::now();
        let log = FailureLog::new(start);
        assert_eq!(log.admit(start), Some(0));
        assert_eq!(log.admit(start), None);
        assert_eq!(log.admit(start + FAILURE_LOG_INTERVAL / 2), None);
        assert_eq!(log.admit(start + FAILURE_LOG_INTERVAL), Some(2));
        assert_eq!(log.admit(start + FAILURE_LOG_INTERVAL * 2), Some(0));
    }

    #[test]
    fn concurrent_failures_are_logged_once() {
        let start = Instant::now();
        let log = FailureLog::new(start);
        let logged: usize = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| (0..1_000).filter(|_| log.admit(start).is_some()).count()))
                .collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).sum()
        });
        assert_eq!(logged, 1);
    }

    #[tokio::test]
    async fn same_key_reuses_resolver() {
        let pool = ResolvePool::default();
        let upstream = upstream();
        let first = pool.get_or_create(7, 0x8005, &upstream).unwrap();
        let second = pool.get_or_create(7, 0x8005, &upstream).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(pool.keys(), vec![(0x8005, upstream.id)]);
    }

    #[tokio::test]
    async fn different_marks_build_separate_resolvers() {
        let pool = ResolvePool::default();
        let upstream = upstream();
        let flow5 = pool.get_or_create(5, 0x8005, &upstream).unwrap();
        let flow7 = pool.get_or_create(7, 0x8007, &upstream).unwrap();

        assert!(!Arc::ptr_eq(&flow5, &flow7));
        let mut keys = pool.keys();
        keys.sort();
        assert_eq!(keys, vec![(0x8005, upstream.id), (0x8007, upstream.id)]);
    }

    #[tokio::test]
    async fn wan_restart_preserves_sharing_and_only_replaces_matching_transports() {
        let pool = ResolvePool::default();
        let upstream = upstream();
        let a = pool.get_or_create(1, 0x8000, &upstream).unwrap();
        let b = pool.get_or_create(2, 0x8000, &upstream).unwrap();
        let old = a.current();
        let weak = Arc::downgrade(&old);

        use landscape_common::event::hub::AppliedRoute;

        let redirect = pool.get_or_create(1, 0x8005, &upstream).unwrap();
        let original = redirect.current();
        let mut routes = AppliedRoutes::default();
        let active = AppliedRoute { generation: 1, available: true };
        routes.ipv6.insert(0, active);
        routes.ipv4.insert(1, active);
        assert_eq!(pool.apply_routes(routes.clone()), 0);
        assert!(Arc::ptr_eq(&old, &a.current()));
        routes.ipv4.insert(0, active);
        assert_eq!(pool.apply_routes(routes.clone()), 1);
        assert!(Arc::ptr_eq(&original, &redirect.current()));
        assert_eq!(pool.apply_routes(routes.clone()), 0);
        routes.ipv4.insert(5, active);
        assert_eq!(pool.apply_routes(routes), 1);
        assert!(!Arc::ptr_eq(&original, &redirect.current()));
        assert!(!Arc::ptr_eq(&old, &b.current()));
        assert!(Arc::ptr_eq(&a.current(), &b.current()));
        // Only an in-flight lookup can still own the retired resolver.
        drop(old);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn invalidate_drops_only_targeted_upstreams() {
        let pool = ResolvePool::default();
        let upstream_a = upstream();
        let upstream_b = upstream();
        let a = pool.get_or_create(7, 0x8000, &upstream_a).unwrap();
        let b = pool.get_or_create(7, 0x8000, &upstream_b).unwrap();

        pool.invalidate(&HashSet::from([upstream_a.id]));

        let a_rebuilt = pool.get_or_create(7, 0x8000, &upstream_a).unwrap();
        let b_kept = pool.get_or_create(7, 0x8000, &upstream_b).unwrap();
        assert!(!Arc::ptr_eq(&a, &a_rebuilt));
        assert!(Arc::ptr_eq(&b, &b_kept));
    }

    #[tokio::test]
    async fn invalidated_resolver_still_receives_routes_until_rules_release_it() {
        let pool = ResolvePool::default();
        let upstream = upstream();
        let old_rule = pool.get_or_create(7, 0x8000, &upstream).unwrap();
        let old = old_rule.current();
        pool.invalidate(&HashSet::from([upstream.id]));
        // Only one dependent rule managed to refresh.
        let refreshed = pool.get_or_create(7, 0x8000, &upstream).unwrap();
        let mut routes = AppliedRoutes::default();
        routes.ipv4.entry(0).or_default().generation = 1;
        assert_eq!(pool.apply_routes(routes.clone()), 2);
        assert!(!Arc::ptr_eq(&old, &old_rule.current()));
        drop(old_rule);
        routes.ipv4.entry(0).or_default().generation += 1;
        assert_eq!(pool.apply_routes(routes), 1);
        assert!(Arc::ptr_eq(&refreshed, &pool.get_or_create(7, 0x8000, &upstream).unwrap()));
    }

    #[tokio::test]
    async fn last_rule_releases_resolver_and_a_new_mark_prunes_its_key() {
        let pool = ResolvePool::default();
        let upstream = DnsUpstreamConfig { use_experimental_pool: Some(true), ..upstream() };
        let resolver = pool.get_or_create(7, 0x8007, &upstream).unwrap();
        let old = Arc::downgrade(&resolver);
        drop(resolver);
        assert!(old.upgrade().is_none());
        let _new = pool.get_or_create(8, 0x8008, &upstream).unwrap();
        assert_eq!(pool.keys(), vec![(0x8008, upstream.id)]);
    }

    #[tokio::test]
    async fn invalidate_empty_set_is_noop() {
        let pool = ResolvePool::default();
        let upstream = upstream();
        let first = pool.get_or_create(7, 0x8005, &upstream).unwrap();

        pool.invalidate(&HashSet::new());

        let second = pool.get_or_create(7, 0x8005, &upstream).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }
}
