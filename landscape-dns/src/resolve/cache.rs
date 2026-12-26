use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use dashmap::DashSet;
use hickory_proto::{
    op::ResponseCode,
    rr::{RData, RecordType, rdata::svcb::SvcParamValue},
};
use moka::{Equivalent, Expiry, future::Cache};
use uuid::Uuid;

use landscape_common::{
    domain::dns::rule::FilterResult,
    domain::flow::{DnsResultSink, DnsRuntimeMarkInfo, FlowMarkInfo},
    system::config::CacheRuntimeConfig,
};

use crate::domain::ParsedDomain;

use super::{answer::DnsAnswer, rule::DNSResolveRuntime};

/// Upper bound on background refreshes per cache. Beyond it a stale answer is
/// still served and a later query retries the refresh.
const MAX_CONCURRENT_REFRESHES: usize = 256;

#[derive(Clone, Debug)]
pub(crate) struct CacheDNSItem {
    pub answer: DnsAnswer,
    pub insert_time: Instant,

    pub min_ttl: u32,
    pub mark: DnsRuntimeMarkInfo,
    pub filter: FilterResult,
    pub matched_rule_id: Option<uuid::Uuid>,
    pub matched_rule_order: Option<u32>,
}

impl CacheDNSItem {
    fn remaining_ttl(&self) -> u32 {
        self.min_ttl
            .saturating_sub(u32::try_from(self.insert_time.elapsed().as_secs()).unwrap_or(u32::MAX))
    }

    fn extend_marks(&self, result: &mut HashSet<FlowMarkInfo>) {
        let info = &self.mark;
        if !info.mark.should_insert_dns_mark() {
            return;
        }
        for rdata in self.answer.records.iter() {
            match &rdata.data {
                RData::A(a) => {
                    result.insert(FlowMarkInfo {
                        mark: info.mark.into(),
                        ip: std::net::IpAddr::V4(a.0),
                        priority: info.priority,
                        qos: info.qos,
                    });
                }
                RData::AAAA(a) => {
                    result.insert(FlowMarkInfo {
                        mark: info.mark.into(),
                        ip: std::net::IpAddr::V6(a.0),
                        priority: info.priority,
                        qos: info.qos,
                    });
                }
                // the ipv4hint / ipv6hint in HTTPS records may be used by the
                // client to connect directly, so write them into the eBPF map
                // as well to keep those connections under route mark control.
                RData::HTTPS(https) => {
                    for (_key, value) in https.0.svc_params.iter() {
                        match value {
                            SvcParamValue::Ipv4Hint(hint) => {
                                for a in hint.0.iter() {
                                    result.insert(FlowMarkInfo {
                                        mark: info.mark.into(),
                                        ip: std::net::IpAddr::V4(a.0),
                                        priority: info.priority,
                                        qos: info.qos,
                                    });
                                }
                            }
                            SvcParamValue::Ipv6Hint(hint) => {
                                for aaaa in hint.0.iter() {
                                    result.insert(FlowMarkInfo {
                                        mark: info.mark.into(),
                                        ip: std::net::IpAddr::V6(aaaa.0),
                                        priority: info.priority,
                                        qos: info.qos,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

type CacheKey = (Arc<str>, RecordType);
pub(crate) type DNSCache = Cache<CacheKey, Arc<CacheDNSItem>>;

// Hash fields in the same order as CacheKey. Arc<str> and &str both
// delegate Hash to str. Reads and invalidations never need to own a name.
#[derive(Hash)]
struct BorrowedKey<'a>(&'a str, RecordType);

impl Equivalent<CacheKey> for BorrowedKey<'_> {
    fn equivalent(&self, key: &CacheKey) -> bool {
        self.1 == key.1 && self.0 == &*key.0
    }
}

/// Keep the stored answer immutable until the caller knows which records
/// it actually needs (live filtering and the unfiltered checks differ).
pub(crate) struct CacheHit {
    pub item: Arc<CacheDNSItem>,
    pub ttl: u32,
    /// The entry has expired and should be refreshed.
    pub stale: bool,
}

/// Marks one entry as being refreshed until dropped.
pub(crate) struct RefreshGuard {
    refreshing: Arc<DashSet<CacheKey>>,
    key: CacheKey,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.refreshing.remove(&self.key);
    }
}

/// A cache rebuild reinserts the entry with its original timestamp.
#[derive(Clone, Copy, Debug, PartialEq)]
struct CacheExpiry {
    max_age: Duration,
    /// How long past expiry an answer may be served; `None` unless optimistic.
    max_stale: Option<Duration>,
}

impl From<&CacheRuntimeConfig> for CacheExpiry {
    fn from(config: &CacheRuntimeConfig) -> Self {
        Self {
            max_age: Duration::from_secs(config.cache_ttl.into()),
            max_stale: config
                .optimistic
                .then(|| Duration::from_secs(config.optimistic_max_stale.into())),
        }
    }
}

impl CacheExpiry {
    /// Age at which an entry with this TTL expires.
    fn fresh_for(&self, min_ttl: u32) -> Duration {
        self.max_age.min(Duration::from_secs(min_ttl.into()))
    }

    /// Age at which the entry can no longer be served, even as stale.
    /// NXDOMAIN is never served stale: it would hide a name that now exists.
    fn servable_for(&self, item: &CacheDNSItem, min_ttl: u32) -> Duration {
        let max_stale = match item.answer.response_code {
            ResponseCode::NoError => self.max_stale.unwrap_or_default(),
            _ => Duration::ZERO,
        };
        self.fresh_for(min_ttl) + max_stale
    }
}

impl Expiry<CacheKey, Arc<CacheDNSItem>> for CacheExpiry {
    fn expire_after_create(
        &self,
        _: &CacheKey,
        item: &Arc<CacheDNSItem>,
        now: Instant,
    ) -> Option<Duration> {
        let age = now.saturating_duration_since(item.insert_time);
        Some(self.servable_for(item, item.min_ttl).saturating_sub(age))
    }

    fn expire_after_update(
        &self,
        key: &CacheKey,
        item: &Arc<CacheDNSItem>,
        now: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(key, item, now)
    }
}

/// Data required to write (or update) one cache entry.
pub(crate) struct CacheEntry {
    pub(crate) domain_key: Arc<str>,
    pub(crate) query_type: RecordType,
    pub(crate) answer: DnsAnswer,
    pub(crate) mark: DnsRuntimeMarkInfo,
    pub(crate) filter: FilterResult,
    pub(crate) matched_rule_id: Option<Uuid>,
    pub(crate) matched_rule_order: Option<u32>,
}

/// Cache operations shared by the resolution chain, admin APIs and runtime
/// swaps: lookup with TTL decrement, insert with datapath side effects and
/// invalidation.
pub(crate) struct CacheHandle {
    cache: DNSCache,
    expiry: CacheExpiry,
    refreshing: Arc<DashSet<CacheKey>>,
    runtime_config: Arc<ArcSwap<CacheRuntimeConfig>>,
    flow_id: u32,
    sink: Arc<dyn DnsResultSink>,
    // Retiring this snapshot waits for any synchronous datapath updates in progress.
    active: RwLock<bool>,
}

impl std::fmt::Debug for CacheHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheHandle")
            .field("cache", &self.cache)
            .field("runtime_config", &self.runtime_config)
            .field("flow_id", &self.flow_id)
            .finish_non_exhaustive()
    }
}

impl CacheHandle {
    pub fn new(
        runtime_config: Arc<ArcSwap<CacheRuntimeConfig>>,
        flow_id: u32,
        sink: Arc<dyn DnsResultSink>,
    ) -> Self {
        let config = runtime_config.load_full();
        let expiry = CacheExpiry::from(&*config);
        Self {
            cache: Cache::builder()
                .max_capacity(config.cache_capacity.into())
                .expire_after(expiry)
                .build(),
            expiry,
            refreshing: Arc::default(),
            runtime_config,
            flow_id,
            sink,
            active: RwLock::new(true),
        }
    }

    /// Whether a config change affects settings fixed when a cache is built.
    pub fn needs_rebuild(old: &CacheRuntimeConfig, new: &CacheRuntimeConfig) -> bool {
        old.cache_capacity != new.cache_capacity || CacheExpiry::from(old) != CacheExpiry::from(new)
    }

    /// Whether this cache may answer with the entry, fresh or stale, once its
    /// TTL is `min_ttl`.
    pub fn is_servable(&self, item: &CacheDNSItem, min_ttl: u32) -> bool {
        item.insert_time.elapsed() < self.expiry.servable_for(item, min_ttl)
    }

    /// Claims the refresh of one entry. Returns `None` while another refresh
    /// of it is running or too many are in flight.
    pub fn begin_refresh(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
    ) -> Option<RefreshGuard> {
        let key = (domain.raw_arc().clone(), query_type);
        if self.refreshing.len() >= MAX_CONCURRENT_REFRESHES || !self.refreshing.insert(key.clone())
        {
            return None;
        }
        Some(RefreshGuard { refreshing: self.refreshing.clone(), key })
    }

    /// Iterates over `(key, item)` pairs as owned `Arc`s, matching the
    /// underlying moka cache's iterator.
    pub fn iter(&self) -> moka::future::Iter<'_, (Arc<str>, RecordType), Arc<CacheDNSItem>> {
        self.cache.iter()
    }

    #[cfg(test)]
    pub async fn get(&self, key: &(Arc<str>, RecordType)) -> Option<Arc<CacheDNSItem>> {
        self.cache.get(key).await
    }

    /// Direct insert for cache migration paths (no TTL computation, no eBPF
    /// side effects): the item keeps its original bookkeeping.
    pub async fn insert_raw(&self, key: (Arc<str>, RecordType), item: Arc<CacheDNSItem>) {
        self.cache.insert(key, item).await;
    }

    pub async fn run_pending_tasks(&self) {
        self.cache.run_pending_tasks().await;
    }

    /// All (mark, ip) pairs held by cached records that must live in the
    /// eBPF flow-dns map.
    pub fn dns_mark_list(&self) -> HashSet<FlowMarkInfo> {
        let mut update_dns_mark_list = HashSet::new();
        for (_key, value) in self.cache.iter() {
            if self.is_servable(&value, value.min_ttl) {
                value.extend_marks(&mut update_dns_mark_list);
            }
        }
        update_dns_mark_list
    }

    pub fn retire(&self) {
        *self.active.write().unwrap_or_else(|err| err.into_inner()) = false;
    }

    pub fn refresh_marks(&self) {
        let active = self.active.write().unwrap_or_else(|err| err.into_inner());
        if *active {
            self.sink.refresh_dns_marks(self.flow_id, self.dns_mark_list().into_iter().collect());
            self.sink.rebuild_route_cache();
        }
    }

    /// Finds a fresh entry, or in optimistic mode an expired one that may
    /// still be served with a short TTL.
    pub async fn lookup(&self, domain: &ParsedDomain, query_type: RecordType) -> Option<CacheHit> {
        let item = self.cache.get(&BorrowedKey(domain.raw(), query_type)).await?;
        if !self.is_servable(&item, item.min_ttl) {
            // Moka evicts these. Removing one here could erase a concurrent refresh.
            return None;
        }
        let stale = item.insert_time.elapsed() >= self.expiry.fresh_for(item.min_ttl);
        let ttl = if stale {
            self.runtime_config.load().optimistic_answer_ttl.min(item.min_ttl)
        } else {
            item.remaining_ttl()
        };
        Some(CacheHit { item, ttl, stale })
    }

    pub async fn invalidate(&self, domain: &ParsedDomain, query_type: RecordType) {
        self.cache.invalidate(&BorrowedKey(domain.raw(), query_type)).await;
    }

    /// Report whether this call removed an entry. A separate presence check
    /// would let two concurrent invalidations both report the same removal.
    pub async fn invalidate_if_present(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
    ) -> bool {
        self.cache.remove(&BorrowedKey(domain.raw(), query_type)).await.is_some()
    }

    pub async fn insert(&self, entry: CacheEntry) {
        let CacheEntry {
            domain_key,
            query_type,
            answer,
            mark,
            filter,
            matched_rule_id,
            matched_rule_order,
        } = entry;
        let record_ttl = answer.records.iter().map(|r| r.ttl).min();
        let min_ttl = match record_ttl {
            Some(ttl) if !answer.is_negative => ttl,
            _ => {
                let cap = self.runtime_config.load().negative_cache_ttl;
                cap.min(record_ttl.unwrap_or(cap))
                    .min(answer.soa.as_ref().map_or(cap, |soa| soa.ttl))
            }
        };

        if min_ttl == 0 {
            self.cache.invalidate(&(domain_key, query_type)).await;
            return;
        }
        let cache_item = CacheDNSItem {
            answer,
            mark,
            insert_time: Instant::now(),
            min_ttl,
            filter,
            matched_rule_id,
            matched_rule_order,
        };
        let mut update_dns_mark_list = HashSet::new();
        cache_item.extend_marks(&mut update_dns_mark_list);

        self.cache.insert((domain_key, query_type), Arc::new(cache_item)).await;

        // hand the resulting marks to the datapath sink
        if !update_dns_mark_list.is_empty() {
            let active = self.active.read().unwrap_or_else(|err| err.into_inner());
            if *active {
                self.sink
                    .record_dns_answer(self.flow_id, update_dns_mark_list.into_iter().collect());
            }
        }
    }

    pub fn resolver_cache_entry(
        resolver: &DNSResolveRuntime,
        domain_key: &Arc<str>,
        query_type: RecordType,
        answer: DnsAnswer,
    ) -> CacheEntry {
        CacheEntry {
            domain_key: domain_key.clone(),
            query_type,
            answer,
            mark: resolver.mark().clone(),
            filter: resolver.filter_mode(),
            matched_rule_id: Some(resolver.get_config_id()),
            matched_rule_order: Some(resolver.order()),
        }
    }
}
