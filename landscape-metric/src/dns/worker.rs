use std::sync::Arc;
use std::time::Duration;

use landscape_common::system::config::DnsMetricRuntimeConfig;
use landscape_common::system::metric::dns::{
    DnsHistoryQueryParams, DnsHistoryResponse, DnsMetric, DnsMetricEvent, DnsSummaryQueryParams,
    DnsSummaryResponse,
};
use landscape_common::utils::time::now_ms;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::bucket::{DnsBucketRow, DnsSummaryParts, dns_bucket_rows_from_batch};
use super::window::DnsRecentWindow;
use crate::runtime::WriteQueueStats;

pub(crate) type DnsBatchTx = mpsc::Sender<Vec<DnsMetric>>;

const DNS_BATCH_MAX_ROWS: usize = 500;
/// Maximum ready events popped per ingestion batch before yielding back to `select!`.
const DNS_INGEST_BATCH_CAP: usize = 512;
/// Idle maintenance cadence to reclaim expired window frames when traffic stops.
const DNS_WINDOW_EVICT_SECS: u64 = 60;
/// DNS 落库间隔上限:write_flush_interval_secs 配置更大时,DNS 仍按此值兜底,
/// 避免默认 30s 配置下 DNS 长时间滞留内存。
const DNS_BATCH_FLUSH_TIMEOUT_SECS: u64 = 15;
/// Safe upper bound (1 year) for timer intervals so extreme config values like `u64::MAX`
/// cannot overflow `Instant` addition or Tokio's timer wheel.
const MAX_TIMER_INTERVAL_SECS: u64 = 365 * 24 * 60 * 60;

fn delayed_interval(secs: u64) -> tokio::time::Interval {
    let period = Duration::from_secs(secs.clamp(1, MAX_TIMER_INTERVAL_SECS));
    let now = tokio::time::Instant::now();
    let start =
        now.checked_add(period).unwrap_or_else(|| now + Duration::from_secs(DNS_WINDOW_EVICT_SECS));
    let mut interval = tokio::time::interval_at(start, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

/// One history write. Both representations are committed or rolled back together.
#[cfg_attr(not(any(feature = "metric-persistent", test)), allow(dead_code))]
pub(crate) struct DnsWriteBatch {
    pub metrics: Vec<DnsMetric>,
    pub buckets: Vec<DnsBucketRow>,
}

impl DnsWriteBatch {
    pub fn new(metrics: Vec<DnsMetric>) -> Self {
        let buckets = dns_bucket_rows_from_batch(&metrics);
        Self { metrics, buckets }
    }
}

#[async_trait::async_trait]
pub(crate) trait DnsMetricSink: Send + Sync {
    async fn apply_dns_batch(&self, batch: DnsWriteBatch) -> bool;
    async fn cleanup_dns(&self, config: &DnsMetricRuntimeConfig);
    async fn query_dns_history(&self, params: DnsHistoryQueryParams) -> DnsHistoryResponse;
    async fn get_dns_summary(&self, params: DnsSummaryQueryParams) -> DnsSummaryResponse;
    /// 1m 预聚合桶摘要:按分钟对齐半开区间 [start_ms, end_ms) 从桶表聚合
    /// (逐行合并,不假设每分钟只有一行),仅服务仪表盘状态卡 DB 查询路径,
    /// 与内存窗口无关。调用方负责分钟对齐。
    async fn get_dns_summary_parts(
        &self,
        start_ms: u64,
        end_ms: u64,
        flow_id: Option<u32>,
    ) -> DnsSummaryParts;
    async fn close(&self);
}

/// DNS 写入 worker:消费原始明细批次,同批聚合出 1m 桶行一并落库
/// (writer 是桶的唯一数据源,桶 = 原始行的忠实分钟聚合),并按 cleanup 周期
/// 执行 dns 清理。与 connect writer 各自独占自己的 sqlite 文件,可并行写,互不阻塞。
pub(crate) async fn run_dns_writer(
    sink: Arc<dyn DnsMetricSink>,
    mut rx: mpsc::Receiver<Vec<DnsMetric>>,
    stats: WriteQueueStats,
    config: DnsMetricRuntimeConfig,
) {
    let mut cleanup_interval = delayed_interval(config.store.cleanup_interval_secs);

    loop {
        tokio::select! {
            _ = cleanup_interval.tick() => sink.cleanup_dns(&config).await,
            batch = rx.recv() => {
                let Some(metrics) = batch else { break };
                if !sink.apply_dns_batch(DnsWriteBatch::new(metrics)).await {
                    stats.failed();
                }
            }
        }
    }
}

/// Buffers events for the history writer only when persistence is enabled.
struct DnsHistoryBuffer<'a> {
    writer: &'a DnsBatchTx,
    stats: WriteQueueStats,
    pending: Vec<DnsMetric>,
}

impl DnsHistoryBuffer<'_> {
    fn push(&mut self, metric: DnsMetric) -> bool {
        self.pending.push(metric);
        self.pending.len() >= DNS_BATCH_MAX_ROWS
    }

    fn flush(&mut self) {
        if !self.pending.is_empty()
            && self.writer.try_send(std::mem::take(&mut self.pending)).is_err()
        {
            self.stats.dropped();
        }
    }

    async fn flush_on_shutdown(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let send = self.writer.send(std::mem::take(&mut self.pending));
        if !matches!(tokio::time::timeout(Duration::from_secs(5), send).await, Ok(Ok(()))) {
            self.stats.dropped();
        }
    }
}

/// DNS 聚合 worker:更新 5min 预聚合窗口(聚合层,纯内存) + 攒批投递 dns writer
/// (writer 同批构建 1m 桶落库)。窗口不落库、不与 DB 合并,重启后为空。
pub(crate) async fn run_dns_worker(
    mut dns_rx: mpsc::Receiver<DnsMetricEvent>,
    writer_tx: Option<DnsBatchTx>,
    queue_stats: WriteQueueStats,
    config: DnsMetricRuntimeConfig,
    window: DnsRecentWindow,
    shutdown: CancellationToken,
) {
    let mut flush_interval = delayed_interval(
        config.store.write_flush_interval_secs.clamp(1, DNS_BATCH_FLUSH_TIMEOUT_SECS),
    );
    let mut evict_interval = delayed_interval(DNS_WINDOW_EVICT_SECS);

    let mut history = writer_tx.as_ref().map(|writer| DnsHistoryBuffer {
        writer,
        stats: queue_stats,
        pending: Vec::new(),
    });
    let mut batch_buf = Vec::with_capacity(DNS_INGEST_BATCH_CAP);

    let writer_closed = async {
        match &writer_tx {
            Some(tx) => tx.closed().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(writer_closed);

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = &mut writer_closed => break,
            _ = flush_interval.tick(), if history.is_some() => {
                if let Some(buffer) = &mut history { buffer.flush(); }
            }
            _ = evict_interval.tick() => {
                window.evict_expired(now_ms());
            }
            count = dns_rx.recv_many(&mut batch_buf, DNS_INGEST_BATCH_CAP) => {
                if count == 0 {
                    break;
                }
                window.ingest_events(&batch_buf, now_ms());
                if let Some(buffer) = &mut history {
                    for ev in batch_buf.drain(..) {
                        if buffer.push(ev.into_metric()) {
                            buffer.flush();
                        }
                    }
                } else {
                    batch_buf.clear();
                }
            }
        }
    }

    dns_rx.close();
    loop {
        while batch_buf.len() < DNS_INGEST_BATCH_CAP {
            match dns_rx.try_recv() {
                Ok(next) => batch_buf.push(next),
                Err(_) => break,
            }
        }
        if batch_buf.is_empty() {
            break;
        }
        window.ingest_events(&batch_buf, now_ms());
        if let Some(buffer) = &mut history {
            for ev in batch_buf.drain(..) {
                if buffer.push(ev.into_metric()) {
                    buffer.flush_on_shutdown().await;
                }
            }
        } else {
            batch_buf.clear();
        }
    }
    if let Some(buffer) = &mut history {
        buffer.flush_on_shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RecordType;
    use landscape_common::system::config::{DnsMetricConfig, RuntimeConfigSource};
    use landscape_common::system::metric::dns::DnsOutcome;

    use super::*;
    use crate::runtime::CHANNEL_CAPACITY;

    fn dns_config() -> DnsMetricRuntimeConfig {
        let mut config = DnsMetricConfig::default().build_runtime();
        config.store.cleanup_interval_secs = 3600;
        config.store.write_flush_interval_secs = 3600;
        config
    }

    fn dns_metric(report_time: u64) -> DnsMetric {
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

    fn dns_metric_event(report_time: u64) -> DnsMetricEvent {
        DnsMetricEvent {
            flow_id: 1,
            domain: Arc::from("example.com"),
            query_type: RecordType::A,
            response_code: ResponseCode::NoError,
            status: DnsOutcome::Normal,
            report_time,
            duration_ms: 12,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            answers: Vec::new(),
        }
    }

    #[derive(Clone, Default)]
    struct RecordingSink {
        batches: Arc<Mutex<Vec<Vec<DnsMetric>>>>,
        bucket_batches: Arc<Mutex<Vec<Vec<DnsBucketRow>>>>,
        cleanups: Arc<Mutex<u32>>,
        fail: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl DnsMetricSink for RecordingSink {
        async fn apply_dns_batch(&self, batch: DnsWriteBatch) -> bool {
            if self.fail.load(Ordering::Relaxed) {
                return false;
            }
            self.batches.lock().unwrap().push(batch.metrics);
            self.bucket_batches.lock().unwrap().push(batch.buckets);
            true
        }
        async fn cleanup_dns(&self, _config: &DnsMetricRuntimeConfig) {
            *self.cleanups.lock().unwrap() += 1;
        }
        async fn query_dns_history(&self, _params: DnsHistoryQueryParams) -> DnsHistoryResponse {
            DnsHistoryResponse::default()
        }
        async fn get_dns_summary(&self, _params: DnsSummaryQueryParams) -> DnsSummaryResponse {
            DnsSummaryResponse::default()
        }
        async fn get_dns_summary_parts(
            &self,
            _start_ms: u64,
            _end_ms: u64,
            _flow_id: Option<u32>,
        ) -> DnsSummaryParts {
            DnsSummaryParts::default()
        }
        async fn close(&self) {}
    }

    #[tokio::test]
    async fn run_dns_writer_applies_batches_and_counts_failures() {
        let sink = RecordingSink::default();
        let writer_sink: Arc<dyn DnsMetricSink> = Arc::new(sink.clone());
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<DnsMetric>>(16);
        let stats = WriteQueueStats::default();
        let writer =
            tokio::spawn(run_dns_writer(writer_sink, writer_rx, stats.clone(), dns_config()));

        writer_tx.send(vec![dns_metric(60_000)]).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while sink.batches.lock().unwrap().is_empty() {
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for dns apply");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        sink.fail.store(true, Ordering::Relaxed);
        writer_tx.send(vec![dns_metric(61_000)]).await.unwrap();
        drop(writer_tx);
        tokio::time::timeout(Duration::from_secs(5), writer).await.unwrap().unwrap();

        assert_eq!(sink.batches.lock().unwrap().len(), 1);
        let (dropped, failed) = stats.snapshot();
        assert_eq!(dropped, 0);
        assert_eq!(failed, 1);
    }

    #[tokio::test]
    async fn dns_writer_builds_bucket_rows_from_batch() {
        let sink = RecordingSink::default();
        let writer_sink: Arc<dyn DnsMetricSink> = Arc::new(sink.clone());
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<DnsMetric>>(16);
        let writer = tokio::spawn(run_dns_writer(
            writer_sink,
            writer_rx,
            WriteQueueStats::default(),
            dns_config(),
        ));

        // 同一 flow:三个不同分钟(4 条中前两条同分钟)→ 3 个桶行,同分钟合并。
        // base 为分钟对齐时间,避免跨分钟边界的不确定性。
        let base = 100_000_000_000u64 / 60_000 * 60_000;
        let metrics = vec![
            dns_metric(base),
            dns_metric(base + 1_000),
            dns_metric(base - 60_000),
            dns_metric(base - 120_000),
        ];
        writer_tx.send(metrics).await.unwrap();
        drop(writer_tx);
        tokio::time::timeout(Duration::from_secs(5), writer).await.unwrap().unwrap();

        assert_eq!(sink.batches.lock().unwrap().len(), 1, "raw batch persisted");
        let bucket_batches = sink.bucket_batches.lock().unwrap();
        assert_eq!(bucket_batches.len(), 1, "bucket rows built from the same batch");
        assert_eq!(bucket_batches[0].len(), 3, "three distinct minutes");
        // 行按 (flow_id, bucket_time) 升序,最新分钟(含 2 条)排在最后。
        let row = &bucket_batches[0][2];
        assert_eq!(row.counts.total_queries, 2, "same-minute metrics merged into one row");
        assert_eq!(row.bucket_time, base);
        assert_eq!(row.report_time, base + 1_000, "row carries the batch's last metric time");
        assert_eq!(row.top_domains, vec![("example.com".to_string(), 2)]);
        assert_eq!(row.top_clients, vec![("127.0.0.1".to_string(), 2)]);
        assert_eq!(row.slowest, vec![("example.com".to_string(), 2, 24)]);
    }

    #[tokio::test]
    async fn dns_worker_flushes_at_max_rows() {
        let (dns_tx, dns_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<DnsMetric>>(16);
        let worker = tokio::spawn(run_dns_worker(
            dns_rx,
            Some(writer_tx),
            WriteQueueStats::default(),
            dns_config(),
            DnsRecentWindow::new(),
            CancellationToken::new(),
        ));

        for i in 0..DNS_BATCH_MAX_ROWS {
            dns_tx.send(dns_metric_event(60_000 + i as u64)).await.unwrap();
        }
        drop(dns_tx);
        tokio::time::timeout(Duration::from_secs(5), worker).await.unwrap().unwrap();

        let mut dns_batches = Vec::new();
        while let Ok(metrics) = writer_rx.try_recv() {
            dns_batches.push(metrics.len());
        }
        assert_eq!(dns_batches, vec![DNS_BATCH_MAX_ROWS]);
    }

    #[tokio::test]
    async fn saturated_history_queue_does_not_block_the_recent_window() {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (writer, _reader) = mpsc::channel(1);
        writer.try_send(Vec::new()).unwrap();
        let stats = WriteQueueStats::default();
        let window = DnsRecentWindow::new();
        let worker = tokio::spawn(run_dns_worker(
            rx,
            Some(writer),
            stats.clone(),
            dns_config(),
            window.clone(),
            CancellationToken::new(),
        ));
        let timestamp = now_ms();
        for _ in 0..DNS_BATCH_MAX_ROWS {
            tx.send(dns_metric_event(timestamp)).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while stats.snapshot().0 == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            window.lightweight_summary_range(0, u64::MAX, None).total_queries,
            DNS_BATCH_MAX_ROWS
        );
        drop(tx);
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn dns_worker_window_is_memory_only_on_shutdown() {
        let (dns_tx, dns_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<DnsMetric>>(16);
        let window = DnsRecentWindow::new();
        let worker = tokio::spawn(run_dns_worker(
            dns_rx,
            Some(writer_tx),
            WriteQueueStats::default(),
            dns_config(),
            window.clone(),
            CancellationToken::new(),
        ));
        let now_ms = now_ms();

        // 窗口内 5 个分钟桶;shutdown 时窗口不落库(纯内存),仅原始行批次投递。
        for offset in 1..=5 {
            let metric = DnsMetricEvent {
                flow_id: 1,
                domain: Arc::from("example.com"),
                query_type: RecordType::A,
                response_code: ResponseCode::NoError,
                status: DnsOutcome::Normal,
                report_time: now_ms.saturating_sub(offset * 60_000),
                duration_ms: 10,
                src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                answers: Vec::new(),
            };
            dns_tx.send(metric).await.unwrap();
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if window.bucket_count() == 5 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for window fill");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        drop(dns_tx);
        tokio::time::timeout(Duration::from_secs(5), worker).await.unwrap().unwrap();

        let mut raw_metrics = 0usize;
        while let Ok(metrics) = writer_rx.try_recv() {
            raw_metrics += metrics.len();
        }
        assert_eq!(raw_metrics, 5, "raw rows flushed at shutdown, window itself not persisted");
    }

    #[tokio::test]
    async fn writer_exit_closes_dns_ingress() {
        let (tx, rx) = mpsc::channel(8);
        let (writer, reader) = mpsc::channel(1);
        let worker = tokio::spawn(run_dns_worker(
            rx,
            Some(writer),
            WriteQueueStats::default(),
            dns_config(),
            DnsRecentWindow::new(),
            CancellationToken::new(),
        ));
        drop(reader);
        tokio::time::timeout(Duration::from_secs(2), tx.closed()).await.unwrap();
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn memory_worker_updates_recent_window_without_a_writer() {
        let (dns_tx, dns_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let window = DnsRecentWindow::new();
        let worker = tokio::spawn(run_dns_worker(
            dns_rx,
            None,
            WriteQueueStats::default(),
            dns_config(),
            window.clone(),
            CancellationToken::new(),
        ));
        dns_tx.send(dns_metric_event(now_ms())).await.unwrap();
        drop(dns_tx);
        worker.await.unwrap();
        assert_eq!(window.bucket_count(), 1);
    }

    #[tokio::test]
    async fn extreme_cleanup_interval_config_does_not_panic_writer() {
        let sink = RecordingSink::default();
        let writer_sink: Arc<dyn DnsMetricSink> = Arc::new(sink.clone());
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<DnsMetric>>(4);
        let mut config = dns_config();
        config.store.cleanup_interval_secs = u64::MAX;

        let writer = tokio::spawn(run_dns_writer(
            writer_sink,
            writer_rx,
            WriteQueueStats::default(),
            config,
        ));
        writer_tx.send(vec![dns_metric(60_000)]).await.unwrap();
        drop(writer_tx);
        tokio::time::timeout(Duration::from_secs(5), writer).await.unwrap().unwrap();
        assert_eq!(sink.batches.lock().unwrap().len(), 1);
    }
}
