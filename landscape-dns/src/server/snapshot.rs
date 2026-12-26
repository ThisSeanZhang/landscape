use std::{borrow::Cow, sync::Arc};

use arc_swap::ArcSwap;
#[cfg(test)]
use arc_swap::Guard;

use landscape_common::domain::flow::DnsResultSink;
use landscape_common::system::config::DnsCacheRuntimeConfig;

use crate::{
    domain::{ParsedDomain, normalize_domain_text},
    resolve::{
        RuntimeSnapshot,
        cache::{CacheDNSItem, CacheHandle},
        engine::ResolveEngine,
        local::LocalResolver,
        redirect::RedirectEngine,
    },
};

/// Migrated cache entries keep a TTL at most this long when rules are
/// refreshed, so stale answers converge quickly after a config change.
pub(crate) const RULE_REFRESH_TTL_CAP: u32 = 5;

/// What part of the runtime snapshot to replace on a config refresh.
pub(crate) enum SnapshotPatch {
    /// Replace both engines; migrated cache TTL is capped.
    Full { redirect_engine: RedirectEngine, resolve_engine: ResolveEngine },
    /// Replace only the resolve engine; migrated cache TTL is capped.
    Resolves { resolve_engine: ResolveEngine },
    /// Replace only the redirect engine, dropping cache entries now claimed
    /// by redirects.
    Redirects { redirect_engine: RedirectEngine },
    /// Rebuild the cache from the current config (capacity/TTL), keeping
    /// both engines.
    RebuildCache,
}

/// Owns the current [`RuntimeSnapshot`] and applies [`SnapshotPatch`]es with
/// cache migration and datapath side effects.
pub(crate) struct SnapshotStore {
    runtime: ArcSwap<RuntimeSnapshot>,
    runtime_config: Arc<ArcSwap<DnsCacheRuntimeConfig>>,
    flow_id: u32,
    local_resolver: Arc<LocalResolver>,
    sink: Arc<dyn DnsResultSink>,
}

impl SnapshotStore {
    pub fn new(
        redirect_engine: RedirectEngine,
        resolve_engine: ResolveEngine,
        runtime_config: Arc<ArcSwap<DnsCacheRuntimeConfig>>,
        flow_id: u32,
        local_resolver: Arc<LocalResolver>,
        sink: Arc<dyn DnsResultSink>,
    ) -> Self {
        let cache = CacheHandle::new(runtime_config.clone(), flow_id, sink.clone());
        Self {
            runtime: ArcSwap::from_pointee(RuntimeSnapshot {
                redirect_engine: Arc::new(redirect_engine),
                resolve_engine: Arc::new(resolve_engine),
                cache,
            }),
            runtime_config,
            flow_id,
            local_resolver,
            sink,
        }
    }

    #[cfg(test)]
    pub fn runtime_config(&self) -> &Arc<ArcSwap<DnsCacheRuntimeConfig>> {
        &self.runtime_config
    }

    pub fn local_resolver(&self) -> &Arc<LocalResolver> {
        &self.local_resolver
    }

    #[cfg(test)]
    pub fn load(&self) -> Guard<Arc<RuntimeSnapshot>> {
        self.runtime.load()
    }

    pub fn load_full(&self) -> Arc<RuntimeSnapshot> {
        self.runtime.load_full()
    }

    /// The service serializes refreshes per flow. Use the same snapshot for
    /// the unchanged engines, the cache scan and the old resolver identities.
    pub async fn apply(&self, patch: SnapshotPatch) {
        let current = self.runtime.load_full();
        let redirect_only = matches!(patch, SnapshotPatch::Redirects { .. });
        let ttl_cap = match &patch {
            SnapshotPatch::Full { .. } | SnapshotPatch::Resolves { .. } => RULE_REFRESH_TTL_CAP,
            _ => u32::MAX,
        };
        let (redirect_engine, resolve_engine) = match patch {
            SnapshotPatch::Full { redirect_engine, resolve_engine } => {
                (Arc::new(redirect_engine), Arc::new(resolve_engine))
            }
            SnapshotPatch::Resolves { resolve_engine } => {
                (current.redirect_engine.clone(), Arc::new(resolve_engine))
            }
            SnapshotPatch::Redirects { redirect_engine } => {
                (Arc::new(redirect_engine), current.resolve_engine.clone())
            }
            SnapshotPatch::RebuildCache => {
                (current.redirect_engine.clone(), current.resolve_engine.clone())
            }
        };

        let cache = CacheHandle::new(self.runtime_config.clone(), self.flow_id, self.sink.clone());
        for (key, item) in current.cache.iter() {
            // The refresh cap applies to the original lifetime. Reject expired
            // entries before matching or cloning any records.
            let min_ttl = item.min_ttl.min(ttl_cap);
            if item.insert_time.elapsed().as_secs() >= u64::from(min_ttl) {
                continue;
            }
            let (domain, query_type) = &*key;
            let Some(name) = cache_domain_name(domain) else { continue };
            if redirect_engine
                .select(&name, *query_type, self.local_resolver.local_answer_provider())
                .is_some()
            {
                continue;
            }
            let item = if redirect_only {
                item
            } else {
                let Some(migrated) =
                    migrate_item(item, &name, &current.resolve_engine, &resolve_engine, min_ttl)
                else {
                    continue;
                };
                migrated
            };
            cache.insert_raw((domain.clone(), *query_type), item).await;
        }
        cache.run_pending_tasks().await;

        // Drain writes to the old map before replacing it. A query holding the
        // old snapshot may still finish and respond to its client.
        current.cache.retire();
        cache.refresh_marks();
        self.runtime.store(Arc::new(RuntimeSnapshot { redirect_engine, resolve_engine, cache }));
    }
}

// Cache keys come from ParsedDomain::raw. Ordinary names can be matched
// directly. Preserve Hickory's text parsing for escaped wire labels.
fn cache_domain_name(domain: &str) -> Option<Cow<'_, str>> {
    if domain.is_ascii() && !domain.contains('\\') {
        Some(normalize_domain_text(domain))
    } else {
        Some(Cow::Owned(ParsedDomain::new(domain).ok()?.name().to_owned()))
    }
}

fn migrate_item(
    item: Arc<CacheDNSItem>,
    name: &str,
    current: &ResolveEngine,
    next: &ResolveEngine,
    min_ttl: u32,
) -> Option<Arc<CacheDNSItem>> {
    let resolver = next.find_match_normalized(name)?;
    let old = item
        .matched_rule_order
        .zip(item.matched_rule_id)
        .and_then(|key| current.get(key))
        .or_else(|| current.find_match_normalized(name))?;
    if item.matched_rule_id.is_some_and(|id| id != resolver.get_config_id())
        || !old.can_reuse_answers_with(resolver)
    {
        return None;
    }

    // Rebuilding a cache (or refreshing a short-lived answer) often leaves
    // all metadata unchanged. Share the entire immutable entry in that case.
    let mark = resolver.mark();
    let filter = resolver.filter_mode();
    let matched_rule_id = Some(resolver.get_config_id());
    let matched_rule_order = Some(resolver.order());
    if item.min_ttl == min_ttl
        && item.matched_rule_id == matched_rule_id
        && item.matched_rule_order == matched_rule_order
        && item.filter == filter
        && item.mark.mark == mark.mark
        && item.mark.priority == mark.priority
        && item.mark.qos == mark.qos
    {
        return Some(item);
    }
    Some(Arc::new(CacheDNSItem {
        answer: item.answer.clone(),
        mark: mark.clone(),
        insert_time: item.insert_time,
        min_ttl,
        filter,
        matched_rule_id,
        matched_rule_order,
    }))
}
