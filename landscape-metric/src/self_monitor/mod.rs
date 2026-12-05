//! 自监控(self-monitor)引擎:实时内存环形缓冲采样 + 可选分钟级 SQLite 持久化。
//!
//! 与 [`crate::ConnectMetricEngine`] / [`crate::DnsMetricEngine`] 保持统一的生命周期:
//! - `off()` 返回关闭态实例,所有查询返回空;
//! - `new(metric_dir, config)` 根据 `enabled` / `history_enabled` 和编译期 feature 启动;
//! - `history_enabled == false` 等同于纯内存模式,不打开 SQLite,历史查询返回空;
//! - `shutdown()` 停止后台采样/记录任务并关闭存储连接。

use std::path::PathBuf;

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::memtrack::{MemoryHistory, MemorySeriesResponse, sampler::DEFAULT_CAPACITY};
use landscape_common::system::config::SelfMonitorRuntimeConfig;
use landscape_common::system::metric::self_monitor::memory::{
    MemHistoryQueryParams, MemHistoryResponse,
};

use crate::runtime::Workers;

#[cfg(any(feature = "metric-persistent", test))]
pub(crate) mod aggregate;
#[cfg(feature = "metric-persistent")]
pub(crate) mod store;
pub(crate) mod worker;

#[cfg(feature = "metric-persistent")]
use store::MemStore;

pub struct SelfMonitorEngine {
    history: MemoryHistory,
    #[cfg(feature = "metric-persistent")]
    store: Option<MemStore>,
    workers: Workers,
}

impl SelfMonitorEngine {
    pub fn off() -> Self {
        Self {
            history: MemoryHistory::new(DEFAULT_CAPACITY),
            #[cfg(feature = "metric-persistent")]
            store: None,
            workers: Workers::default(),
        }
    }

    pub async fn new(path: PathBuf, config: SelfMonitorRuntimeConfig) -> Result<Self, String> {
        if !config.enabled || !cfg!(feature = "mem-track") {
            return Ok(Self::off());
        }

        #[cfg(feature = "metric-persistent")]
        let store = if config.history_enabled { Some(MemStore::open(&path).await?) } else { None };
        #[cfg(not(feature = "metric-persistent"))]
        let _ = path;

        let mut engine = Self {
            #[cfg(feature = "metric-persistent")]
            store,
            ..Self::off()
        };
        engine.start(config);
        Ok(engine)
    }

    fn start(&mut self, config: SelfMonitorRuntimeConfig) {
        let sampler = spawn_task(
            task_label::task::MEM_SAMPLE,
            worker::run_memory_sampler(self.history.clone(), self.workers.stop.clone()),
        );
        self.workers.push(sampler);

        #[cfg(feature = "metric-persistent")]
        if let Some(store) = &self.store {
            let recorder = spawn_task(
                task_label::task::METRIC_MEM_RECORDER,
                worker::run_memory_recorder(
                    store.clone(),
                    config.retention_days,
                    self.workers.stop.clone(),
                ),
            );
            self.workers.push(recorder);
        }
        #[cfg(not(feature = "metric-persistent"))]
        let _ = config;
    }

    pub async fn shutdown(&self) {
        self.workers.shutdown().await;
        #[cfg(feature = "metric-persistent")]
        if let Some(store) = &self.store {
            store.close().await;
        }
    }

    pub fn recent_series(&self, limit: usize, subsystem: Option<&str>) -> MemorySeriesResponse {
        self.history.recent_series(limit, subsystem)
    }

    pub async fn query_history(&self, params: &MemHistoryQueryParams) -> MemHistoryResponse {
        #[cfg(feature = "metric-persistent")]
        if let Some(store) = &self.store {
            return store.query_history(params).await;
        }
        #[cfg(not(feature = "metric-persistent"))]
        let _ = params;
        MemHistoryResponse::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::config::{LandscapeSelfMonitorConfig, RuntimeConfigSource};

    #[tokio::test]
    async fn history_only_opens_database_when_enabled_and_features_present() {
        let dir = tempfile::tempdir().unwrap();
        let metric_dir = dir.path().join("metrics");
        let config = LandscapeSelfMonitorConfig::default().build_runtime();
        let engine = SelfMonitorEngine::new(metric_dir.clone(), config).await.unwrap();
        if cfg!(all(feature = "mem-track", feature = "metric-persistent")) {
            let entries: Vec<_> = metric_dir
                .read_dir()
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(entries.iter().any(|name| name.contains("_memory.sqlite")));
        } else {
            assert!(!metric_dir.exists());
        }
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn history_disabled_does_not_open_database_and_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let metric_dir = dir.path().join("metrics");
        let config =
            LandscapeSelfMonitorConfig { history_enabled: Some(false), ..Default::default() }
                .build_runtime();
        let engine = SelfMonitorEngine::new(metric_dir.clone(), config).await.unwrap();
        assert!(!metric_dir.exists());
        assert!(
            engine.query_history(&MemHistoryQueryParams::default()).await.timestamps.is_empty()
        );
        engine.shutdown().await;
    }
}
