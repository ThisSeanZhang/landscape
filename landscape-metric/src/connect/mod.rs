use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::error::DbError;
use landscape_common::system::config::{ConnectMetricRuntimeConfig, MetricStoreBackend};
use landscape_common::system::metric::connect::{
    ConnectGlobalStats, ConnectHistoryQueryParams, ConnectHistoryResponse, ConnectKey,
    ConnectMetric, ConnectMetricPoint, ConnectRealtimeStatus, IfaceRealtimeStat, IpHistoryStat,
    IpRealtimeStat, MetricResolution,
};
use landscape_common::utils::time::now_ms;
use tokio::sync::mpsc;

use crate::runtime::{CHANNEL_CAPACITY, Workers};

pub(crate) mod batch;
pub(crate) mod flow;
#[cfg(feature = "metric-persistent")]
pub(crate) mod store;
pub(crate) mod worker;

use batch::Batch;
use flow::{
    FlowCache, IfaceRealtimeCache, collect_connect_infos, collect_realtime_iface_stats,
    collect_realtime_ip_stats, second_points_by_key, second_window_ms,
};
#[cfg(feature = "metric-persistent")]
use store::ConnectStore;
use worker::ConnectMetricSink;

pub struct ConnectMetricEngine {
    sink: Option<Arc<dyn ConnectMetricSink>>,
    connect_tx: Option<mpsc::Sender<ConnectMetric>>,
    workers: Workers,
    flow_cache: FlowCache,
    iface_realtime: IfaceRealtimeCache,
    second_window_ms: u64,
}

impl ConnectMetricEngine {
    pub fn off() -> Self {
        Self {
            sink: None,
            connect_tx: None,
            workers: Workers::default(),
            flow_cache: Arc::new(RwLock::new(HashMap::new())),
            iface_realtime: Arc::new(RwLock::new(HashMap::new())),
            second_window_ms: 0,
        }
    }

    pub async fn new(path: PathBuf, config: ConnectMetricRuntimeConfig) -> Result<Self, String> {
        if !config.enabled {
            return Ok(Self::off());
        }
        let sink: Option<Arc<dyn ConnectMetricSink>> = match config.store.backend {
            MetricStoreBackend::Memory => None,
            MetricStoreBackend::Sqlite => {
                #[cfg(feature = "metric-persistent")]
                {
                    Some(Arc::new(ConnectStore::open(path, config.store.max_bytes).await?))
                }
                #[cfg(not(feature = "metric-persistent"))]
                {
                    let _ = path;
                    return Err(landscape_common::system::metric::MetricError::SqliteUnavailable
                        .to_string());
                }
            }
        };
        Ok(Self { sink, ..Self::off() }.start(config))
    }

    fn start(mut self, config: ConnectMetricRuntimeConfig) -> Self {
        self.second_window_ms = second_window_ms(&config);
        let stats = self.workers.stats.clone();
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let writer_tx = self.sink.as_ref().map(|sink| {
            let (writer_tx, writer_rx) = mpsc::channel::<Batch>(256);
            let writer = spawn_task(
                task_label::task::METRIC_CONNECT_WRITER,
                worker::run_connect_writer(sink.clone(), writer_rx, stats.clone(), config.clone()),
            );
            self.workers.push(writer);
            writer_tx
        });
        let agg_worker = spawn_task(
            task_label::task::METRIC_CONNECT_WORKER,
            worker::run_connect_worker(
                rx,
                writer_tx,
                stats,
                config,
                self.flow_cache.clone(),
                self.iface_realtime.clone(),
                self.workers.stop.clone(),
            ),
        );
        self.workers.push_front(agg_worker);
        self.connect_tx = Some(tx);
        self
    }

    pub fn get_connect_msg_channel(&self) -> Option<mpsc::Sender<ConnectMetric>> {
        self.connect_tx.clone()
    }

    pub fn writer_stats(&self) -> (u64, u64) {
        self.workers.stats.snapshot()
    }

    pub async fn shutdown(&self) {
        self.workers.shutdown().await;
        if let Some(sink) = &self.sink {
            sink.close().await;
        }
    }

    pub async fn connect_infos(&self) -> Vec<ConnectRealtimeStatus> {
        collect_connect_infos(&self.flow_cache, now_ms())
    }

    pub async fn get_realtime_ip_stats(&self, is_src: bool) -> Vec<IpRealtimeStat> {
        collect_realtime_ip_stats(&self.flow_cache, now_ms(), is_src)
    }

    pub async fn get_realtime_iface_stats(&self) -> Vec<IfaceRealtimeStat> {
        collect_realtime_iface_stats(&self.iface_realtime, now_ms())
    }

    pub async fn query_metric_by_key(
        &self,
        key: ConnectKey,
        resolution: MetricResolution,
    ) -> Result<Vec<ConnectMetricPoint>, DbError> {
        if resolution == MetricResolution::Second {
            let cutoff = now_ms().saturating_sub(self.second_window_ms);
            return Ok(second_points_by_key(&self.flow_cache, &key, cutoff));
        }
        match &self.sink {
            Some(sink) => sink.query_metric_by_key(key, resolution).await,
            None => Ok(Default::default()),
        }
    }

    pub async fn history_summaries_complex(
        &self,
        params: ConnectHistoryQueryParams,
    ) -> Result<ConnectHistoryResponse, DbError> {
        match &self.sink {
            Some(sink) => sink.history_summaries_complex(params).await,
            None => Ok(Default::default()),
        }
    }

    pub async fn history_src_ip_stats(
        &self,
        params: ConnectHistoryQueryParams,
    ) -> Result<Vec<IpHistoryStat>, DbError> {
        match &self.sink {
            Some(sink) => sink.history_src_ip_stats(params).await,
            None => Ok(Default::default()),
        }
    }

    pub async fn history_dst_ip_stats(
        &self,
        params: ConnectHistoryQueryParams,
    ) -> Result<Vec<IpHistoryStat>, DbError> {
        match &self.sink {
            Some(sink) => sink.history_dst_ip_stats(params).await,
            None => Ok(Default::default()),
        }
    }

    pub async fn get_global_stats(
        &self,
        force_refresh: bool,
    ) -> Result<ConnectGlobalStats, DbError> {
        match &self.sink {
            Some(sink) => sink.get_global_stats(force_refresh).await,
            None => Ok(Default::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::config::{ConnectMetricConfig, RuntimeConfigSource};
    use landscape_common::system::metric::connect::ConnectStatusType;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    #[tokio::test]
    async fn memory_shutdown_stops_worker() {
        let mut config = ConnectMetricConfig::default().build_runtime();
        config.store.backend = MetricStoreBackend::Memory;
        config.store.cleanup_interval_secs = 3600;
        let engine = ConnectMetricEngine::new(PathBuf::new(), config).await.unwrap();
        let tx = engine.get_connect_msg_channel().unwrap();
        let now = now_ms();
        tx.send(ConnectMetric::from_domain(
            1_000,
            1,
            now - 1_000,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
            10_001,
            20_001,
            1,
            1,
            11,
            100,
            10,
            200,
            20,
            ConnectStatusType::Active,
        ))
        .await
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !engine.connect_infos().await.is_empty() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for active flow");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let flow_cache = Arc::downgrade(&engine.flow_cache);
        engine.shutdown().await;
        drop(engine);

        tokio::time::timeout(Duration::from_secs(1), async {
            while flow_cache.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("metric worker did not stop after shutdown");
    }
}
