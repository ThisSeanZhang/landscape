use std::{path::PathBuf, sync::Arc};

use landscape_common::{service::ServiceStatus, system::config::SelfMonitorRuntimeConfig};
use landscape_metric::SelfMonitorEngine;
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::supervisor::{
    MetricComponent, Pipeline, drain, first_attempt_complete, wait_for_change,
};

pub(super) struct SelfMonitorService {
    path: PathBuf,
    pipeline: Pipeline<SelfMonitorRuntimeConfig, SelfMonitorEngine>,
}

impl SelfMonitorService {
    pub(super) fn new(path: PathBuf, desired: watch::Receiver<SelfMonitorRuntimeConfig>) -> Self {
        Self {
            path,
            pipeline: Pipeline::new(desired, SelfMonitorEngine::off()),
        }
    }
}

#[async_trait::async_trait]
impl MetricComponent for SelfMonitorService {
    type Config = SelfMonitorRuntimeConfig;
    type Engine = SelfMonitorEngine;

    fn pipeline(&self) -> &Pipeline<Self::Config, Self::Engine> {
        &self.pipeline
    }

    fn enabled(config: &Self::Config) -> bool {
        config.enabled && cfg!(feature = "mem-track")
    }

    async fn serve(
        &self,
        config: &Self::Config,
        rx: &mut watch::Receiver<Self::Config>,
        stop: &CancellationToken,
        ready: &mut Option<oneshot::Sender<()>>,
    ) -> Result<(), String> {
        self.pipeline.status.set(ServiceStatus::Staring);
        let engine = Arc::new(SelfMonitorEngine::new(self.path.clone(), config.clone()).await?);
        if stop.is_cancelled() || *rx.borrow() != *config || rx.has_changed().is_err() {
            self.pipeline.status.set(ServiceStatus::Stopping);
            drain(engine.shutdown()).await;
            return Ok(());
        }
        self.pipeline.engine.store(engine.clone());
        self.pipeline.status.set(ServiceStatus::Running);
        first_attempt_complete(ready);
        wait_for_change(rx, config, stop).await;
        self.pipeline.status.set(ServiceStatus::Stopping);
        self.pipeline.engine.store(self.pipeline.off.clone());
        drain(engine.shutdown()).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use landscape_common::system::config::{LandscapeSelfMonitorConfig, RuntimeConfigSource};
    use landscape_common::system::metric::self_monitor::memory::MemHistoryQueryParams;

    use super::*;

    fn start(
        metric_dir: PathBuf,
        rx: watch::Receiver<SelfMonitorRuntimeConfig>,
    ) -> (Arc<SelfMonitorService>, CancellationToken, tokio::task::JoinHandle<()>) {
        let monitor = Arc::new(SelfMonitorService::new(metric_dir, rx));
        let service = monitor.clone();
        let stop = CancellationToken::new();
        let token = stop.clone();
        let (ready, _) = oneshot::channel();
        let task = tokio::spawn(async move { service.supervise(&token, ready).await });
        (monitor, stop, task)
    }

    #[tokio::test]
    async fn history_only_opens_its_database_when_both_features_are_available() {
        let dir = tempfile::tempdir().unwrap();
        let metric_dir = dir.path().join(landscape_common::LANDSCAPE_METRIC_DIR_NAME);
        let config = LandscapeSelfMonitorConfig::default().build_runtime();
        let (_tx, rx) = watch::channel(config);
        let (monitor, stop, task) = start(metric_dir.clone(), rx);
        if cfg!(all(feature = "mem-track", feature = "metric-persistent")) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while monitor.status() != ServiceStatus::Running {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            for file in metric_dir.read_dir().unwrap() {
                assert!(file.unwrap().file_name().to_string_lossy().contains("_memory.sqlite"));
            }
        } else {
            tokio::task::yield_now().await;
            assert!(!metric_dir.exists());
        }
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn history_disabled_behaves_like_memory_backend() {
        let dir = tempfile::tempdir().unwrap();
        let metric_dir = dir.path().join(landscape_common::LANDSCAPE_METRIC_DIR_NAME);
        let config =
            LandscapeSelfMonitorConfig { history_enabled: Some(false), ..Default::default() }
                .build_runtime();
        let (_tx, rx) = watch::channel(config);
        let (monitor, stop, task) = start(metric_dir.clone(), rx);
        if cfg!(feature = "mem-track") {
            tokio::time::timeout(Duration::from_secs(5), async {
                while monitor.status() != ServiceStatus::Running {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        let query = MemHistoryQueryParams {
            start_time: 60_000,
            end_time: 120_000,
            ..Default::default()
        };
        assert!(monitor.engine().query_history(&query).await.timestamps.is_empty());
        assert!(!metric_dir.exists());
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn sampling_follows_its_own_settings_and_build_capability() {
        let dir = tempfile::tempdir().unwrap();
        let metric_dir = dir.path().join(landscape_common::LANDSCAPE_METRIC_DIR_NAME);
        let mut config = LandscapeSelfMonitorConfig {
            enabled: Some(false),
            history_enabled: Some(false),
            ..Default::default()
        }
        .build_runtime();
        let (tx, rx) = watch::channel(config.clone());
        let (monitor, stop, task) = start(metric_dir.clone(), rx);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(monitor.engine().recent_series(10, None).timestamps.is_empty());

        config.enabled = true;
        tx.send_replace(config.clone());
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            !monitor.engine().recent_series(10, None).timestamps.is_empty(),
            cfg!(feature = "mem-track")
        );

        config.enabled = false;
        tx.send_replace(config);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(monitor.engine().recent_series(10, None).timestamps.is_empty());
        assert!(!metric_dir.exists());
        stop.cancel();
        task.await.unwrap();
    }
}
