#[cfg(feature = "metric-persistent")]
use std::time::Duration;

use landscape_common::memtrack::MemoryHistory;
use landscape_common::memtrack::sampler::DEFAULT_SAMPLE_INTERVAL;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "metric-persistent")]
use super::aggregate::MinuteAggregator;
#[cfg(feature = "metric-persistent")]
use super::store::MemStore;

/// 实时内存环形缓冲采样 worker:每秒采样一次写入进程内 `MemoryHistory`。
pub(crate) async fn run_memory_sampler(history: MemoryHistory, stop: CancellationToken) {
    let mut ticker = tokio::time::interval(DEFAULT_SAMPLE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = ticker.tick() => history.sample(),
        }
    }
}

/// 持久化分钟聚合记录 worker:每秒采样 → 分钟聚合 → 入库,并按天执行保留期清理。
#[cfg(feature = "metric-persistent")]
pub(crate) async fn run_memory_recorder(
    store: MemStore,
    retention_days: u64,
    stop: CancellationToken,
) {
    const CLEANUP_INTERVAL: Duration = Duration::from_secs(24 * 3600);

    let mut ticker = tokio::time::interval(DEFAULT_SAMPLE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut cleanup = tokio::time::interval(CLEANUP_INTERVAL);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut aggregator = MinuteAggregator::new();

    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            // interval 首个 tick 立即触发,启动时的清理由此覆盖。
            _ = cleanup.tick() => store.cleanup(retention_days).await,
            _ = ticker.tick() => {
                let finished = aggregator.ingest(&landscape_common::memtrack::capture_compact());
                // 写失败不中断:分钟行已丢失,聚合器已翻转到新分钟。
                let _ = store.record_minute(&finished).await;
            }
        }
    }
    aggregator.discard_current();
}
