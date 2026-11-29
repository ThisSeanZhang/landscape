use landscape_common::{
    concurrency::task_label,
    config_service::geo::{
        GeoError, GeoFileCacheKey, GeoIpConfig, GeoIpLookupResult, GeoIpSource, GeoIpSourceConfig,
        GeoSourceKind, GeoTaskPhase, GeoTaskProgress, QueryGeoKey, RawDatState,
    },
    database::store::{Change, ConfigStore},
    flow::ip_mark::{IpMarkInfo, WanIPRuleSource, WanIpRuleConfig},
    memtrack::{TaggedFuture, subsystem_from_task_label},
    service::controller::ConfigStoreController,
    utils::time::get_f64_timestamp,
};
use uuid::Uuid;

use std::{
    collections::HashMap, collections::HashSet, fs, future::Future, net::IpAddr, sync::Arc,
    time::Duration,
};

use landscape_common::{args::LAND_HOME_PATH, event::dns::DstIpEvent};
use landscape_core::geo_cache::{
    CacheWriteOutcome, GeoCacheDatabase, IpCacheRepository, IpCidrRow,
};
use landscape_database::{
    geo_ip::repository::GeoIpSourceConfigRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::broadcast;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use super::ip_values::geo_ip_content_hash;
use super::raw_file::{raw_dat_path, remove_raw_dat, sweep_orphan_raw_files};
use super::storage::{geo_snapshot_path, remove_geo_snapshot, sweep_orphan_geo_snapshots};
use super::{GeoCacheApplyResult, GeoTaskMode, GeoTaskRegistry, TaskGuard};

mod legacy;
mod snapshot_pipeline;
#[cfg(test)]
mod tests;

const A_DAY: u64 = 60 * 60 * 24;

#[derive(Clone)]
pub struct GeoIpService {
    store: GeoIpSourceConfigRepository,
    cache: IpCacheRepository,
    dst_ip_events_tx: broadcast::Sender<DstIpEvent>,
    tasks: GeoTaskRegistry,
    stop_token: CancellationToken,
    tracker: TaskTracker,
}

impl GeoIpService {
    pub async fn new(
        store: LandscapeDBServiceProvider,
        dst_ip_events_tx: broadcast::Sender<DstIpEvent>,
    ) -> Self {
        let store = store.geo_ip_rule_store();

        let cache = IpCacheRepository::new(
            GeoCacheDatabase::open_ip(&LAND_HOME_PATH).await.expect("open geo ip cache db"),
        );

        let service = Self {
            store,
            cache,
            dst_ip_events_tx,
            tasks: GeoTaskRegistry::default(),
            stop_token: CancellationToken::new(),
            tracker: TaskTracker::new(),
        };
        let service_clone = service.clone();
        let stop_token = service.stop_token.clone();
        service.spawn_tracked(task_label::task::GEO_IP_OBSERVER, async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(A_DAY));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

            // The current network may not be ready; delaying the update check.
            tokio::select! {
                _ = stop_token.cancelled() => {},
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    loop {
                        service_clone.refresh(false).await;
                        tokio::select! {
                            _ = stop_token.cancelled() => break,
                            _ = ticker.tick() => {},
                        }
                    }
                }
            }
            tracing::info!("geo ip daily refresh loop stopped");
        });
        service
    }

    fn spawn_tracked<Fut>(
        &self,
        label: &'static str,
        future: Fut,
    ) -> tokio::task::JoinHandle<Fut::Output>
    where
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let tag = subsystem_from_task_label(label);
        self.tracker.spawn(
            TaggedFuture::new(tag, future).instrument(tracing::info_span!("task", task = label)),
        )
    }

    pub async fn shutdown_and_wait(&self, timeout: Duration) {
        self.stop_token.cancel();
        self.tasks.cancel_all();
        self.tracker.close();
        match tokio::time::timeout(timeout, self.tracker.wait()).await {
            Ok(()) => tracing::info!("geo ip background tasks stopped"),
            Err(_) => tracing::warn!(
                "geo ip shutdown timed out after {timeout:?}; in-flight refresh may still be draining"
            ),
        }
    }

    pub fn task_progress_snapshot(&self) -> Vec<GeoTaskProgress> {
        self.tasks.progress_snapshot()
    }

    pub fn cancel_geo_task(&self, id: Uuid) -> bool {
        self.tasks.cancel_task(id)
    }

    pub async fn extend_geo_key_ips(
        &self,
        geo_key: &landscape_common::config_service::geo::GeoConfigKey,
        output: &mut Vec<landscape_common::flow::ip_mark::IpConfig>,
    ) {
        if let Err(e) =
            self.cache.extend_cidrs(&geo_key.name, &geo_key.key, output, |cidr| cidr).await
        {
            tracing::error!("load geo ip cache {}/{} failed: {}", geo_key.name, geo_key.key, e);
        }
    }

    fn notify_dst_ip_updated(&self, changed_keys: HashSet<GeoFileCacheKey>) {
        if changed_keys.is_empty() {
            return;
        }
        let _ = self.dst_ip_events_tx.send(DstIpEvent::GeoIpUpdated { changed_keys });
    }

    pub async fn convert_config_to_runtime_rule(
        &self,
        configs: Vec<WanIpRuleConfig>,
    ) -> Vec<IpMarkInfo> {
        // Keep one `IpMarkInfo` per CIDR. Building the candidates first and
        // deduplicating in place avoids a second full HashSet while large GEO
        // entries are being converted.
        let mut result = Vec::new();
        for config in configs.into_iter() {
            let priority = config.index as u16;
            let mark = config.mark;
            for each in config.source.into_iter() {
                match each {
                    WanIPRuleSource::GeoKey(config_key) => {
                        if let Err(e) = self
                            .cache
                            .extend_cidrs(&config_key.name, &config_key.key, &mut result, |cidr| {
                                IpMarkInfo { mark, cidr, priority }
                            })
                            .await
                        {
                            tracing::error!(
                                "load geo ip cache {}/{} failed: {}",
                                config_key.name,
                                config_key.key,
                                e
                            );
                        }
                    }
                    WanIPRuleSource::Config(cidr) => {
                        result.push(IpMarkInfo { mark, cidr, priority });
                    }
                }
            }
        }

        finalize_runtime_rules(result)
    }

    fn spawn_geo_task(
        &self,
        config: GeoIpSourceConfig,
        mode: GeoTaskMode,
        cancel: CancellationToken,
        legacy: Option<Arc<legacy::LegacyIpCache>>,
    ) {
        let service = self.clone();
        let source_id = config.id;
        self.spawn_tracked(task_label::task::GEO_IP_OBSERVER, async move {
            let _guard = TaskGuard::new(service.tasks.clone(), source_id);
            service.run_geo_task(config, mode, &cancel, legacy).await;
        });
    }

    fn try_spawn_download_task(&self, config: GeoIpSourceConfig) -> bool {
        match self.tasks.insert(config.id, GeoSourceKind::Ip, GeoTaskPhase::Downloading) {
            Ok(cancel) => {
                self.spawn_geo_task(config, GeoTaskMode::Download, cancel, None);
                true
            }
            Err(()) => false,
        }
    }

    fn spawn_restore_task(
        &self,
        config: &GeoIpSourceConfig,
        legacy: Option<Arc<legacy::LegacyIpCache>>,
    ) {
        if let Ok(cancel) = self.tasks.insert(config.id, GeoSourceKind::Ip, GeoTaskPhase::Verifying)
        {
            self.spawn_geo_task(config.clone(), GeoTaskMode::RestoreOnly, cancel, legacy);
        }
    }

    /// Raw source bytes: the output of the `fetch` stage, kept for offline
    /// rebuilds and for exporting the original file.
    pub async fn get_raw_dat(&self, id: Uuid) -> Result<Vec<u8>, GeoError> {
        let dat_path = raw_dat_path("ip", id);
        if dat_path.exists() {
            return fs::read(&dat_path)
                .map_err(|e| GeoError::RawDatReadFailed(format!("{dat_path:?}: {e}")));
        }
        if self.find_by_id(id).await?.is_none() {
            return Err(GeoError::IpNotFound(id));
        }
        Err(GeoError::RawDatMissing)
    }

    pub async fn get_snapshot_or_start_download(&self, id: Uuid) -> Result<RawDatState, GeoError> {
        let snapshot_path = geo_snapshot_path("ip", id);
        if snapshot_path.exists() {
            let bytes = fs::read(&snapshot_path)
                .map_err(|e| GeoError::RawDatReadFailed(format!("{snapshot_path:?}: {e}")))?;
            return Ok(RawDatState::Ready(bytes));
        }

        let Some(config) = self.find_by_id(id).await? else {
            return Err(GeoError::IpNotFound(id));
        };
        if !matches!(config.source, GeoIpSource::Url { .. }) {
            return Err(GeoError::RawDatMissing);
        }

        match self.tasks.insert(id, GeoSourceKind::Ip, GeoTaskPhase::Downloading) {
            Ok(cancel) => {
                self.spawn_geo_task(config, GeoTaskMode::Download, cancel, None);
                Ok(RawDatState::Started)
            }
            Err(()) => Ok(RawDatState::Running),
        }
    }

    pub async fn refresh(&self, force: bool) {
        let configs: Vec<GeoIpSourceConfig> = self.store.list().await.unwrap();

        // Only touch the old cache when at least one URL source has neither a
        // snapshot nor a raw file. After the one-time migration the snapshots
        // exist, so later refreshes never decode the legacy files again.
        let need_legacy = configs.iter().any(|config| {
            matches!(config.source, GeoIpSource::Url { .. })
                && !geo_snapshot_path("ip", config.id).exists()
                && !raw_dat_path("ip", config.id).exists()
        });
        // Bincode decoding of the pre-0.25 cache can take hundreds of
        // milliseconds; keep it off the async workers.
        let legacy_cache = if need_legacy {
            let cache = tokio::task::spawn_blocking(legacy::LegacyIpCache::load)
                .await
                .unwrap_or_default();
            Some(Arc::new(cache))
        } else {
            None
        };

        let mut config_names = HashSet::new();
        let mut config_ids = HashSet::new();
        let now = get_f64_timestamp();

        for config in configs {
            config_names.insert(config.name.clone());
            config_ids.insert(config.id);

            match &config.source {
                GeoIpSource::Url { next_update_at, .. } => {
                    let has_snapshot = geo_snapshot_path("ip", config.id).exists();
                    let has_raw = raw_dat_path("ip", config.id).exists();

                    // On an upgrade the old raw/snapshot files are absent but
                    // the pre-0.25 cache may still hold valid data. Restore
                    // that first: a scheduled download that fails must not be
                    // the only path attempted.
                    let has_legacy =
                        legacy_cache.as_ref().is_some_and(|cache| cache.has_name(&config.name));
                    if !has_snapshot && !has_raw && has_legacy {
                        tracing::info!(
                            "geo ip source '{}' has only legacy cache; migrating before download",
                            config.name
                        );
                        self.spawn_restore_task(&config, legacy_cache.clone());
                        continue;
                    }

                    // No snapshot, raw, or legacy cache means nothing to
                    // rebuild from: fetch immediately instead of waiting.
                    let due = force || *next_update_at < now || (!has_snapshot && !has_raw);
                    if due {
                        if !self.try_spawn_download_task(config.clone()) {
                            tracing::debug!(
                                "geo ip source {} refresh already running",
                                config.name
                            );
                        }
                    } else {
                        self.spawn_restore_task(&config, legacy_cache.clone());
                    }
                }
                GeoIpSource::Direct { data } => {
                    let result = self.write_direct_to_cache(&config.name, data).await;
                    self.notify_dst_ip_updated(result.changed_keys);
                }
            }
        }

        self.sweep_orphans(&config_names, &config_ids).await;
    }

    /// Remove cache rows, raw dat files, and snapshots whose source config no
    /// longer exists. Runs on every refresh so the daily tick also sweeps
    /// orphans left behind by deleted configs.
    async fn sweep_orphans(&self, config_names: &HashSet<String>, config_ids: &HashSet<Uuid>) {
        let need_to_remove = self
            .cache
            .list_keys()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|key| !config_names.contains(&key.name))
            .collect::<Vec<GeoFileCacheKey>>();
        for key in need_to_remove {
            if let Err(e) = self.cache.delete_by_name(&key.name, &key.key).await {
                tracing::error!("delete geo ip cache {}/{} failed: {}", key.name, key.key, e);
            }
        }

        let removed = sweep_orphan_raw_files("ip", config_ids);
        if !removed.is_empty() {
            tracing::debug!("swept {} orphan geo ip raw file(s)", removed.len());
        }
        let removed = sweep_orphan_geo_snapshots("ip", config_ids);
        if !removed.is_empty() {
            tracing::debug!("swept {} orphan geo ip snapshot file(s)", removed.len());
        }
    }

    pub async fn refresh_one(&self, name: &str) -> Result<(), GeoError> {
        let configs: Vec<GeoIpSourceConfig> =
            self.store.list().await.map_err(|e| GeoError::IpConfigStoreFailed(e.to_string()))?;
        let Some(config) = configs.into_iter().find(|c| c.name == name) else {
            return Err(GeoError::IpConfigNotFound(name.to_string()));
        };

        match &config.source {
            GeoIpSource::Url { .. } => {
                // A manual refresh can be the first action after an upgrade.
                // Prefer the pre-0.25 cache over a download here as well, so
                // the same upgrade path is covered from both entry points.
                if !geo_snapshot_path("ip", config.id).exists()
                    && !raw_dat_path("ip", config.id).exists()
                {
                    let legacy = tokio::task::spawn_blocking(legacy::LegacyIpCache::load)
                        .await
                        .unwrap_or_default();
                    if legacy.has_name(&config.name) {
                        tracing::info!(
                            "geo ip source '{}' has only legacy cache; migrating before manual download",
                            config.name
                        );
                        self.spawn_restore_task(&config, Some(Arc::new(legacy)));
                        return Ok(());
                    }
                }

                if !self.try_spawn_download_task(config) {
                    return Err(GeoError::TaskAlreadyRunning);
                }
            }
            GeoIpSource::Direct { data } => {
                let result = self.write_direct_to_cache(&config.name, data).await;
                self.store
                    .upsert(config.clone())
                    .await
                    .map_err(|e| GeoError::IpConfigStoreFailed(e.to_string()))?;
                self.notify_dst_ip_updated(result.changed_keys);
            }
        }
        Ok(())
    }

    async fn write_direct_to_cache(
        &self,
        name: &str,
        data: &[landscape_common::config_service::geo::GeoIpDirectItem],
    ) -> GeoCacheApplyResult {
        let result: HashMap<String, Vec<landscape_common::flow::ip_mark::IpConfig>> =
            data.iter().map(|item| (item.key.clone(), item.values.clone())).collect();
        self.replace_cache_by_name(name, result).await
    }

    async fn replace_cache_by_name(
        &self,
        name: &str,
        result: HashMap<String, Vec<landscape_common::flow::ip_mark::IpConfig>>,
    ) -> GeoCacheApplyResult {
        let mut apply = GeoCacheApplyResult::default();
        let mut stale_keys: HashSet<GeoFileCacheKey> =
            self.cache.keys_for_name(name).await.unwrap_or_default().into_iter().collect();

        for (key, values) in result {
            let geo_key = key.to_ascii_uppercase();
            let cache_key = GeoFileCacheKey { name: name.to_string(), key: geo_key.clone() };
            stale_keys.remove(&cache_key);

            let content_hash = geo_ip_content_hash(&values);
            let cidrs: Vec<IpCidrRow> = values
                .iter()
                .map(|config| {
                    IpCidrRow::from_ip(config.ip, config.prefix.min(u8::MAX as u32) as u8)
                })
                .collect();

            match self.cache.replace_by_name(name, &geo_key, &content_hash, cidrs).await {
                Ok(CacheWriteOutcome::Unchanged) => apply.unchanged_keys += 1,
                Ok(CacheWriteOutcome::Inserted | CacheWriteOutcome::Updated) => {
                    apply.changed_keys.insert(cache_key);
                }
                Err(e) => {
                    tracing::error!("write geo ip cache {}/{} failed: {}", name, geo_key, e)
                }
            }
        }

        for key in stale_keys {
            match self.cache.delete_by_name(&key.name, &key.key).await {
                Ok(true) => {
                    apply.changed_keys.insert(key);
                    apply.deleted_keys += 1;
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::error!("delete geo ip cache {}/{} failed: {}", key.name, key.key, e)
                }
            }
        }
        apply
    }
}

fn finalize_runtime_rules(mut result: Vec<IpMarkInfo>) -> Vec<IpMarkInfo> {
    // Configs arrive sorted by ascending index, so for equal CIDRs the lowest
    // priority number must win. Sorting by priority before dedup preserves
    // that rule without a second hash-based copy.
    result.sort_unstable_by_key(|info| (info.cidr.ip, info.cidr.prefix, info.priority));
    result.dedup_by(|left, right| left.cidr == right.cidr);
    result
}

impl GeoIpService {
    pub async fn search_keys(&self, query: &QueryGeoKey) -> Result<Vec<GeoFileCacheKey>, GeoError> {
        Ok(self.cache.search_keys(query).await?)
    }

    pub async fn list_all_keys(&self) -> Vec<GeoFileCacheKey> {
        self.cache.list_keys().await.unwrap_or_default()
    }

    pub async fn get_cache_value_by_key(&self, key: &GeoFileCacheKey) -> Option<GeoIpConfig> {
        self.cache.load_entry(&key.name, &key.key).await.unwrap_or_else(|e| {
            tracing::error!("load geo ip cache {}/{} failed: {}", key.name, key.key, e);
            None
        })
    }

    pub async fn lookup_ip(&self, input: &str) -> Result<Vec<GeoIpLookupResult>, GeoError> {
        let ip = input
            .parse::<IpAddr>()
            .map_err(|_| GeoError::IpInvalidLookupAddress(input.to_string()))?;

        let hits = self.cache.lookup_ip(ip).await.map_err(GeoError::from)?;

        let mut grouped: HashMap<GeoFileCacheKey, Vec<landscape_common::flow::ip_mark::IpConfig>> =
            HashMap::new();
        for hit in hits {
            grouped.entry(hit.key).or_default().push(landscape_common::flow::ip_mark::IpConfig {
                ip: hit.network,
                prefix: hit.prefix_len as u32,
            });
        }

        let mut result = grouped
            .into_iter()
            .map(|(key, values)| GeoIpLookupResult { key, values })
            .collect::<Vec<_>>();
        result.sort_by(|a, b| a.key.key.cmp(&b.key.key).then(a.key.name.cmp(&b.key.name)));
        Ok(result)
    }

    pub async fn query_geo_by_name(&self, name: Option<String>) -> Vec<GeoIpSourceConfig> {
        self.store.query_by_name(name).await.unwrap()
    }

    pub async fn update_geo_config_by_bytes(
        &self,
        name: String,
        file_bytes: impl Into<Vec<u8>>,
    ) -> Result<(), GeoError> {
        let config = self
            .query_geo_by_name(Some(name.clone()))
            .await
            .into_iter()
            .find(|config| config.name == name)
            .ok_or_else(|| GeoError::IpConfigNotFound(name.clone()))?;
        let cancel = self
            .tasks
            .insert(config.id, GeoSourceKind::Ip, GeoTaskPhase::Verifying)
            .map_err(|()| GeoError::TaskAlreadyRunning)?;
        self.spawn_geo_task(config, GeoTaskMode::Upload(file_bytes.into()), cancel, None);
        Ok(())
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for GeoIpService {
    type Id = Uuid;

    type Config = GeoIpSourceConfig;

    type Store = GeoIpSourceConfigRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    async fn notify_changed(&self, changes: Vec<Change<Self::Config>>) {
        for change in changes {
            self.tasks.cancel_task(change.new.id);
            if let GeoIpSource::Direct { ref data } = change.new.source {
                let result = self.write_direct_to_cache(&change.new.name, data).await;
                self.notify_dst_ip_updated(result.changed_keys);
            }
        }
    }

    async fn notify_deleted(&self, old: Self::Config) {
        self.tasks.cancel_task(old.id);
        remove_raw_dat("ip", old.id);
        remove_geo_snapshot("ip", old.id);
    }
}
