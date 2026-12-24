use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use landscape_common::{
    database::error::DbError,
    domain::geo::{GeoConfigKey, GeoFileCacheKey},
};
use tokio::sync::Mutex;

use super::{DomainMatcher, SiteCacheRepository, site::MatcherBatch};

/// Cache identity of one compiled geo matcher: the source file key plus the
/// optional attribute filter. `inverse` is deliberately not part of the key —
/// positive and negative references share the same compiled matcher.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct GeoMatcherCacheKey {
    pub source: GeoFileCacheKey,
    pub attribute_key: Option<String>,
}

/// Young orphans are protected: a matcher swapped just before a heartbeat
/// must survive until the event's consumer picks it up (milliseconds in a
/// healthy system — an hour is far above that, negligible against the
/// daily heartbeat). Unreferenced and older entries are collected.
const GC_GRACE: Duration = Duration::from_secs(60 * 60);

/// A successful build records the source hash even when its filter produced
/// no effective rules. An empty result has no matcher for DNS to negate.
struct CachedMatcher {
    matcher: Option<Arc<DomainMatcher>>,
    content_hash: Arc<str>,
    /// When this entry was inserted or swapped; stamps the GC grace.
    swapped_at: Instant,
}

impl CachedMatcher {
    fn can_collect(&self, drifted: bool, grace: Duration) -> bool {
        self.swapped_at.elapsed() >= grace
            && match &self.matcher {
                Some(matcher) => Arc::strong_count(matcher) == 1,
                // Empty results have no consumer Arc to signal demand. Keep
                // drifted ones until a successful refresh can notify engines.
                None => !drifted,
            }
    }
}

enum CacheHit {
    Ready(Arc<DomainMatcher>),
    Empty(Arc<str>),
}

/// One hash probe and at most one read snapshot per source, regardless
/// of how many of its attribute filters are materialized.
type Variants = HashMap<Option<String>, CachedMatcher>;
type MatcherMap = HashMap<GeoFileCacheKey, Variants>;

#[derive(Default)]
struct BuildState {
    /// A lookup can recover an empty entry for one engine. The next
    /// reconciliation must still notify the other engines using that source.
    pending: HashSet<GeoFileCacheKey>,
}

/// Which entries one reconcile pass examines.
enum Scope<'a> {
    /// Every materialized entry, collecting verified orphans — heartbeat path.
    Full,
    /// Only entries of the given source keys — change-notify path.
    Sources(&'a HashSet<GeoFileCacheKey>),
}

/// Owns the compiled [`DomainMatcher`]s of the geo site cache: matchers are
/// lazily compiled per key on first use, and reconciliation swaps drifted
/// entries in place so consumers rebuild engines from ready matchers
/// instead of re-reading raw rules. A failure preserves the previous matcher
/// and hash so the next reconciliation can detect the same drift. Non-empty
/// hits only take the short map lock. A separate async gate serializes builds
/// and reconciliation to bound peak compilation memory, coalesce simultaneous
/// misses and prevent stale in-flight loads from publishing after a removal.
#[derive(Clone)]
pub struct SiteMatcherRegistry {
    repo: SiteCacheRepository,
    matchers: Arc<Mutex<MatcherMap>>,
    builds: Arc<Mutex<BuildState>>,
    gc_grace: Duration,
}

impl SiteMatcherRegistry {
    pub fn new(repo: SiteCacheRepository) -> Self {
        Self {
            repo,
            matchers: Arc::new(Mutex::new(MatcherMap::default())),
            builds: Arc::new(Mutex::new(BuildState::default())),
            gc_grace: GC_GRACE,
        }
    }

    async fn cached(
        &self,
        source: &GeoFileCacheKey,
        attribute: &Option<String>,
    ) -> Option<CacheHit> {
        let map = self.matchers.lock().await;
        let cached = map.get(source)?.get(attribute)?;
        Some(match &cached.matcher {
            Some(matcher) => CacheHit::Ready(matcher.clone()),
            None => CacheHit::Empty(cached.content_hash.clone()),
        })
    }

    async fn source_hash(&self, source: &GeoFileCacheKey) -> Result<Option<String>, DbError> {
        self.repo.load_entry_hash(&source.name, &source.key).await.inspect_err(|error| {
            tracing::error!(?source, %error, "keep geo matchers after failed hash probe");
        })
    }

    /// Empty results have no consumer Arc. Recheck their hash on lookup so
    /// an engine rebuilding after a failed notification can recover at once.
    pub async fn get_or_build(&self, config: &GeoConfigKey) -> Option<Arc<DomainMatcher>> {
        let source = config.get_file_cache_key();
        if let Some(CacheHit::Ready(matcher)) = self.cached(&source, &config.attribute_key).await {
            return Some(matcher);
        }

        let mut builds = self.builds.lock().await;
        let empty_hash = match self.cached(&source, &config.attribute_key).await {
            Some(CacheHit::Ready(matcher)) => return Some(matcher),
            Some(CacheHit::Empty(hash)) => {
                let Ok(Some(current)) = self.source_hash(&source).await else {
                    return None;
                };
                if current == hash.as_ref() {
                    return None;
                }
                Some(hash)
            }
            None => None,
        };
        let mut variants = self
            .build(&source, vec![config.attribute_key.clone()])
            .await
            .inspect_err(|error| tracing::error!(?source, %error, "failed to build geo matcher"))
            .ok()?;
        let cached = variants.remove(&config.attribute_key)?;
        let mut map = self.matchers.lock().await;
        if empty_hash.is_some_and(|old| old != cached.content_hash) {
            builds.pending.insert(source.clone());
        }
        let matcher = cached.matcher.clone();
        map.entry(source).or_default().insert(config.attribute_key.clone(), cached);
        matcher
    }

    /// The full heartbeat checks all sources for drift and collects orphans.
    ///
    /// - expired, unreferenced matchers and unchanged empty results are
    ///   collected before rebuilding the remaining drifted variants;
    /// - entries whose source key is gone are removed and reported so
    ///   consumers can drop any matcher they still hold;
    /// - a read or compile failure keeps the previous live matcher serving.
    ///
    /// Callers must announce the returned keys so engines rebuild.
    pub async fn reconcile(&self) -> HashSet<GeoFileCacheKey> {
        self.run_reconcile(Scope::Full).await
    }

    /// Scoped rebuild for a change notification: recompiles (or removes)
    /// only entries of the changed sources and returns the ones with a
    /// definite outcome — cost proportionate to `targets`, the same order
    /// as the pre-reconciliation refresh. Drift discovery and GC stay with
    /// [`SiteMatcherRegistry::reconcile`].
    pub async fn reconcile_sources(
        &self,
        targets: &HashSet<GeoFileCacheKey>,
    ) -> HashSet<GeoFileCacheKey> {
        if targets.is_empty() {
            return HashSet::new();
        }
        self.run_reconcile(Scope::Sources(targets)).await
    }

    async fn run_reconcile(&self, scope: Scope<'_>) -> HashSet<GeoFileCacheKey> {
        let mut builds = self.builds.lock().await;
        let sources: Vec<_> = {
            let map = self.matchers.lock().await;
            match scope {
                Scope::Full => map.keys().cloned().collect(),
                Scope::Sources(targets) => {
                    targets.iter().filter(|source| map.contains_key(*source)).cloned().collect()
                }
            }
        };

        // Stage outcomes until the whole pass can be published without
        // awaiting. Cancellation must not lose a pending change notification.
        let mut updates = Vec::new();
        let mut changed = HashSet::new();
        for source in sources {
            let Ok(hash) = self.source_hash(&source).await else {
                continue;
            };
            let mut filters = Vec::new();
            {
                let mut map = self.matchers.lock().await;
                let variants = map.get_mut(&source).expect("build gate protects the snapshot");
                // A failed compile aborts the whole batch. Exclude expired
                // orphans before they can block a live variant's refresh.
                variants.retain(|attr, cached| {
                    let drifted = Some(cached.content_hash.as_ref()) != hash.as_deref();
                    if matches!(scope, Scope::Full) && cached.can_collect(drifted, self.gc_grace) {
                        return false;
                    }
                    if drifted {
                        filters.push(attr.clone());
                    }
                    true
                });
                if filters.is_empty() {
                    if builds.pending.contains(&source) {
                        changed.insert(source);
                    } else if variants.is_empty() {
                        map.remove(&source);
                    }
                    continue;
                }
            }
            match self.build(&source, filters).await {
                Ok(fresh) => updates.push((source, fresh)),
                Err(error) => {
                    tracing::error!(?source, %error, "failed to refresh geo matchers, keeping previous versions");
                }
            }
        }

        let mut map = self.matchers.lock().await;
        let published = Instant::now();
        for (source, mut fresh) in updates {
            // GC grace starts at publication, even for the first matcher
            // of a long reconciliation pass.
            for cached in fresh.values_mut() {
                cached.swapped_at = published;
            }
            if fresh.is_empty() {
                map.remove(&source);
            } else {
                map.get_mut(&source).expect("build gate protects the snapshot").extend(fresh);
            }
            changed.insert(source);
        }
        for source in &changed {
            // Keep an emptied pending key discoverable until publication so
            // cancellation cannot strand the notification between passes.
            if builds.pending.remove(source) && map.get(source).is_some_and(Variants::is_empty) {
                map.remove(source);
            }
        }
        changed
    }

    /// Every requested filter gets a result, even if it has no effective
    /// rules. Only a missing source returns an empty map. A failed build
    /// publishes neither partial matchers nor the new source hash.
    async fn build(
        &self,
        source: &GeoFileCacheKey,
        filters: Vec<Option<String>>,
    ) -> Result<Variants, DbError> {
        let Some((hash, batches)) = self.repo.load_matcher_batches(source, &filters).await? else {
            return Ok(Variants::new());
        };

        let empty = batches.is_empty();
        let compile = move || {
            let mut variants = Variants::with_capacity(filters.len());
            let hash: Arc<str> = hash.into();
            for filter in filters {
                let matcher = MatcherBatch::compile(&batches, filter.as_deref())?.map(Arc::new);
                variants.insert(
                    filter,
                    CachedMatcher {
                        matcher,
                        content_hash: hash.clone(),
                        swapped_at: Instant::now(),
                    },
                );
            }
            Ok(variants)
        };
        if empty {
            return compile();
        }
        tokio::task::spawn_blocking(compile).await.map_err(|error| {
            DbError::Internal(format!("geo matcher compile task failed: {error}"))
        })?
    }
}

#[cfg(test)]
impl SiteMatcherRegistry {
    /// Number of cached variants, including successful empty results.
    pub(super) async fn materialized_len(&self) -> usize {
        self.matchers.lock().await.values().map(Variants::len).sum()
    }

    pub(super) async fn assert_empty(&self) {
        assert!(self.matchers.lock().await.is_empty());
        assert!(self.builds.lock().await.pending.is_empty());
    }

    /// Test instances with a custom GC grace — `Duration::ZERO` disables
    /// the young-orphan protection, since an `Instant` older than the
    /// default grace cannot be fabricated on short-uptime machines.
    pub(super) fn with_gc_grace(repo: SiteCacheRepository, gc_grace: Duration) -> Self {
        Self { gc_grace, ..Self::new(repo) }
    }
}
