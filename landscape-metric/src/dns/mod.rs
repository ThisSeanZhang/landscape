use std::path::PathBuf;
use std::sync::Arc;

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::system::config::{DnsMetricRuntimeConfig, MetricStoreBackend};
use landscape_common::system::metric::dns::{
    DnsHistoryQueryParams, DnsHistoryResponse, DnsLightweightSummaryResponse, DnsLiveDashboard,
    DnsMetricEvent, DnsSummaryQueryParams, DnsSummaryResponse,
};
use landscape_common::utils::time::now_ms;
use tokio::sync::mpsc;

use crate::runtime::{CHANNEL_CAPACITY, Workers};

pub(crate) mod bucket;
mod dashboard;
mod interner;
mod latency;
mod ranking;
#[cfg(feature = "metric-persistent")]
pub(crate) mod store;
pub(crate) mod window;
pub(crate) mod worker;

use bucket::{minute_end, minute_start};
#[cfg(feature = "metric-persistent")]
use store::DnsStore;
use window::{DNS_RECENT_WINDOW_SECS, DnsRecentWindow};
use worker::DnsMetricSink;

pub struct DnsMetricEngine {
    sink: Option<Arc<dyn DnsMetricSink>>,
    dns_tx: Option<mpsc::Sender<DnsMetricEvent>>,
    workers: Workers,
    dns_window: DnsRecentWindow,
}

impl DnsMetricEngine {
    pub fn off() -> Self {
        Self {
            sink: None,
            dns_tx: None,
            workers: Workers::default(),
            dns_window: DnsRecentWindow::new(),
        }
    }

    pub async fn new(path: PathBuf, config: DnsMetricRuntimeConfig) -> Result<Self, String> {
        if !config.enabled {
            return Ok(Self::off());
        }
        let sink: Option<Arc<dyn DnsMetricSink>> = match config.store.backend {
            MetricStoreBackend::Memory => None,
            MetricStoreBackend::Sqlite => {
                #[cfg(feature = "metric-persistent")]
                {
                    Some(Arc::new(DnsStore::open(path, config.store.max_bytes).await?))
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

    fn start(mut self, config: DnsMetricRuntimeConfig) -> Self {
        let stats = self.workers.stats.clone();
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let writer_tx = self.sink.as_ref().map(|sink| {
            let (writer_tx, writer_rx) = mpsc::channel(256);
            let writer = spawn_task(
                task_label::task::METRIC_DNS_WRITER,
                worker::run_dns_writer(sink.clone(), writer_rx, stats.clone(), config.clone()),
            );
            self.workers.push(writer);
            writer_tx
        });
        let agg_worker = spawn_task(
            task_label::task::METRIC_DNS_WORKER,
            worker::run_dns_worker(
                rx,
                writer_tx,
                stats,
                config,
                self.dns_window.clone(),
                self.workers.stop.clone(),
            ),
        );
        self.workers.push_front(agg_worker);
        self.dns_tx = Some(tx);
        self
    }

    pub fn get_dns_msg_channel(&self) -> Option<mpsc::Sender<DnsMetricEvent>> {
        self.dns_tx.clone()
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

    pub fn get_dns_live_dashboard(&self, flow_id: Option<u32>) -> DnsLiveDashboard {
        self.dns_window.dashboard(now_ms(), flow_id)
    }

    pub async fn query_dns_history(&self, params: DnsHistoryQueryParams) -> DnsHistoryResponse {
        match &self.sink {
            Some(sink) => sink.query_dns_history(params).await,
            None => Default::default(),
        }
    }

    /// Homepage counts come from the recent in-memory window in every storage mode.
    pub async fn get_dns_lightweight_summary(
        &self,
        params: DnsSummaryQueryParams,
    ) -> DnsLightweightSummaryResponse {
        let Some((start, end)) = normalized_dns_range(&params, now_ms()) else {
            return Default::default();
        };
        self.dns_window.lightweight_summary_range(start, end, params.flow_id)
    }

    /// Dashboard history uses minute buckets, falling back to raw rows for a sub-minute range.
    pub async fn get_dns_summary(&self, params: DnsSummaryQueryParams) -> DnsSummaryResponse {
        let Some(sink) = &self.sink else { return Default::default() };
        if let Some((start, end)) = normalized_dns_range(&params, now_ms()) {
            return sink
                .get_dns_summary_parts(start, end, params.flow_id)
                .await
                .into_summary_response();
        }
        sink.get_dns_summary(params).await
    }
}

/// 将查询参数归一为分钟对齐的半开区间 [start, end)。
/// 默认 (0,0) 补全为最近 5 分钟;归一后 start >= end(倒置区间)时返回 None,
/// 由调用方处理:lightweight 返回空,summary 回退原始行。
fn normalized_dns_range(params: &DnsSummaryQueryParams, now_ms: u64) -> Option<(u64, u64)> {
    let (mut start_time, mut end_time) = (params.start_time, params.end_time);
    if start_time == 0 && end_time == 0 {
        start_time = now_ms.saturating_sub(DNS_RECENT_WINDOW_SECS * 1000);
        end_time = now_ms;
    } else if end_time == 0 {
        end_time = now_ms;
    }
    let start = minute_start(start_time);
    let end = minute_end(end_time);
    if start >= end {
        return None;
    }
    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::metric::dns::{DnsMetric, DnsOutcome};
    use std::net::{IpAddr, Ipv4Addr};

    fn window_metric(report_time: u64) -> DnsMetric {
        DnsMetric {
            flow_id: 1,
            domain: "example.com".to_string(),
            query_type: "A".to_string(),
            response_code: "NOERROR".to_string(),
            status: DnsOutcome::Normal,
            report_time,
            duration_ms: 12,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            answers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn dns_parts_complete_default_range_params() {
        let window = DnsRecentWindow::new();
        let now_ms = 100_000_000_000u64;
        window.ingest(&window_metric(now_ms - 1_000), now_ms);

        let (start, end) = normalized_dns_range(&DnsSummaryQueryParams::default(), now_ms).unwrap();
        let summary = window.lightweight_summary_range(start, end, None);
        assert_eq!(summary.total_queries, 1, "default (0,0) range completed and hit window");
        assert_eq!(summary.avg_duration_ms, 12.0);
    }

    #[tokio::test]
    async fn dns_parts_complete_missing_end_time() {
        let window = DnsRecentWindow::new();
        let now_ms = 100_000_000_000u64;
        let report_time = minute_start(now_ms - 60_000) + 1;
        window.ingest(&window_metric(report_time), now_ms);

        let (start, end) = normalized_dns_range(
            &DnsSummaryQueryParams {
                start_time: minute_start(report_time),
                end_time: 0,
                flow_id: None,
            },
            now_ms,
        )
        .unwrap();
        let summary = window.lightweight_summary_range(start, end, None);
        assert_eq!(summary.total_queries, 1, "end_time=0 completed to now and hit window");
    }

    #[tokio::test]
    async fn dns_parts_window_only_never_merges_buckets() {
        let window = DnsRecentWindow::new();
        let now_ms = 100_000_000_000u64;
        window.ingest(&window_metric(now_ms - 60_000), now_ms);

        let (start, end) = normalized_dns_range(&DnsSummaryQueryParams::default(), now_ms).unwrap();
        let parts = window.lightweight_summary_range(start, end, None);
        assert_eq!(parts.total_queries, 1, "window-only data served");

        // 窗口不落库、查询不合并桶:跨越窗口下界的区间,更早部分在纯内存下不存在。
        let wide_start = minute_start(now_ms - 2 * DNS_RECENT_WINDOW_SECS * 1000);
        let parts = window.lightweight_summary_range(wide_start, end, None);
        assert_eq!(parts.total_queries, 1, "older part absent from memory-only window");
    }

    #[tokio::test]
    async fn dns_parts_filter_by_flow() {
        let window = DnsRecentWindow::new();
        let now_ms = 100_000_000_000u64;
        let minute = minute_start(now_ms);
        let mut metric = window_metric(minute + 10);
        metric.flow_id = 1;
        window.ingest(&metric, now_ms);
        let mut other = window_metric(minute + 20);
        other.flow_id = 2;
        window.ingest(&other, now_ms);

        let (start, end) = normalized_dns_range(&DnsSummaryQueryParams::default(), now_ms).unwrap();
        let flow_one = window.lightweight_summary_range(start, end, Some(1));
        assert_eq!(flow_one.total_queries, 1);
        let all = window.lightweight_summary_range(start, end, None);
        assert_eq!(all.total_queries, 2);
    }

    #[tokio::test]
    async fn dns_parts_subminute_range_returns_none() {
        let now_ms = 100_000_000_000u64;
        // 分钟内的短区间会被放宽到整个分钟(分钟粒度语义);
        // 倒置区间(起点晚于终点且跨分钟)归一后为空 → 回退原始行。
        let widened = normalized_dns_range(
            &DnsSummaryQueryParams {
                start_time: now_ms - 10_000,
                end_time: now_ms,
                flow_id: None,
            },
            now_ms,
        );
        assert!(widened.is_some(), "sub-minute forward range widens to the whole minute");

        let inverted = normalized_dns_range(
            &DnsSummaryQueryParams {
                start_time: now_ms,
                end_time: now_ms - 60_000,
                flow_id: None,
            },
            now_ms,
        );
        assert!(inverted.is_none(), "inverted cross-minute range must fall back to raw rows");
    }

    #[tokio::test]
    async fn normalized_range_handles_u64_max_end_time_without_overflow() {
        let window = DnsRecentWindow::new();
        let now_ms = 100_000_000_000u64;
        window.ingest(&window_metric(now_ms - 1_000), now_ms);

        for end_time in [u64::MAX, u64::MAX - 1, u64::MAX - 30_000] {
            let (start, end) = normalized_dns_range(
                &DnsSummaryQueryParams {
                    start_time: now_ms - 60_000,
                    end_time,
                    flow_id: None,
                },
                now_ms,
            )
            .expect("near-u64::MAX end_time must saturate instead of wrapping");
            assert_eq!(end, u64::MAX);
            let summary = window.lightweight_summary_range(start, end, None);
            assert_eq!(summary.total_queries, 1);
        }
    }
}
