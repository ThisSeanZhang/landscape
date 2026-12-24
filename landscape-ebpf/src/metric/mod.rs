use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::system::metric::connect::{ConnectMetric, ConnectStatusType};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use tokio::time::{Duration, MissedTickBehavior, interval, timeout};
use tokio_util::sync::CancellationToken;

use crate::maps::LandscapeMapPath;

/// 事件源实际终止方式,决定服务最终状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventSourceStopOutcome {
    /// join 返回 Ok(()),正常退出
    #[default]
    Clean,
    /// join 返回 Err,事件源任务内部 panic
    Panicked,
    /// 预算内未退出,已 abort 强杀
    Aborted,
}

/// 事件源句柄的行为抽象:生产端为 ebpf ringbuf,测试端注入 mock。
#[async_trait]
pub trait MetricSourceHandle: Send + Sync {
    /// 触发取消信号,让后台任务尽快退出(只发信号,不等待回收)。
    fn request_stop(&self);
    /// Wait for an unsolicited exit. Cancel-safe when racing a configuration change.
    async fn wait_for_exit(&mut self);
    /// 限时回收:正常退出/panic/超时 abort,返回实际终止方式。消费句柄。
    async fn stop_with_budget(self: Box<Self>, budget: Duration) -> EventSourceStopOutcome;
}

pub trait MetricSourceFactory: Send + Sync {
    fn spawn(
        &self,
        connect_msg_tx: mpsc::Sender<ConnectMetric>,
    ) -> Result<Box<dyn MetricSourceHandle>, String>;

    /// Whether an independent DPI sample source should be supervised. Only the
    /// eBPF-backed factory opts in (and only when the PoC env switch is on).
    fn dpi_enabled(&self) -> bool {
        false
    }

    /// Spawn the independent DPI sample source, if configured. Supervised
    /// separately from the connect source so a parser bug cannot stall connect
    /// metric ingestion; `Ok(None)` means DPI is disabled.
    fn spawn_dpi(&self) -> Result<Option<Box<dyn MetricSourceHandle>>, String> {
        Ok(None)
    }
}

pub struct EbpfMetricSourceFactory {
    paths: Arc<LandscapeMapPath>,
}

impl EbpfMetricSourceFactory {
    pub fn new(paths: Arc<LandscapeMapPath>) -> Self {
        Self { paths }
    }
}

impl MetricSourceFactory for EbpfMetricSourceFactory {
    fn spawn(
        &self,
        connect_msg_tx: mpsc::Sender<ConnectMetric>,
    ) -> Result<Box<dyn MetricSourceHandle>, String> {
        Ok(Box::new(ConnectMetricEventSource::spawn(self.paths.clone(), connect_msg_tx)?))
    }

    fn dpi_enabled(&self) -> bool {
        crate::dpi::poc_enabled()
    }

    fn spawn_dpi(&self) -> Result<Option<Box<dyn MetricSourceHandle>>, String> {
        if !crate::dpi::poc_enabled() {
            return Ok(None);
        }
        Ok(Some(Box::new(crate::dpi::DpiSampleSource::spawn(self.paths.clone())?)))
    }
}

/// Process-wide totals for reports lost between the ring buffer and the consumer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnectMetricDrops {
    pub full_active: u64,
    pub full_terminal: u64,
    pub closed_active: u64,
    pub closed_terminal: u64,
    pub invalid_size: u64,
}

#[derive(Default)]
struct DropCounter {
    count: AtomicU64,
    reported: AtomicU64,
    next_warn_secs: AtomicU64,
}

impl DropCounter {
    fn record(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    // Called only after returning from libbpf. A fallback tick can report
    // suppressed drops even if no further events arrive.
    fn take_warning(&self, now_secs: u64) -> Option<u64> {
        let next = self.next_warn_secs.load(Ordering::Relaxed);
        let dropped = self.count.load(Ordering::Relaxed);
        if now_secs < next || dropped == self.reported.load(Ordering::Relaxed) {
            return None;
        }
        self.next_warn_secs
            .compare_exchange(next, now_secs + 60, Ordering::Relaxed, Ordering::Relaxed)
            .ok()?;
        self.reported.store(dropped, Ordering::Relaxed);
        Some(dropped)
    }
}

struct ConnectDropCounters {
    start: Instant,
    full_active: DropCounter,
    full_terminal: DropCounter,
    closed_active: DropCounter,
    closed_terminal: DropCounter,
    invalid_size: DropCounter,
    last_invalid_size: AtomicUsize,
}

static CONNECT_DROPS: LazyLock<ConnectDropCounters> = LazyLock::new(ConnectDropCounters::new);

/// Read cumulative report drops across source restarts. Each field is sampled independently.
pub fn connect_metric_drops() -> ConnectMetricDrops {
    CONNECT_DROPS.snapshot()
}

impl ConnectDropCounters {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            full_active: DropCounter::default(),
            full_terminal: DropCounter::default(),
            closed_active: DropCounter::default(),
            closed_terminal: DropCounter::default(),
            invalid_size: DropCounter::default(),
            last_invalid_size: AtomicUsize::default(),
        }
    }

    fn snapshot(&self) -> ConnectMetricDrops {
        ConnectMetricDrops {
            full_active: self.full_active.count.load(Ordering::Relaxed),
            full_terminal: self.full_terminal.count.load(Ordering::Relaxed),
            closed_active: self.closed_active.count.load(Ordering::Relaxed),
            closed_terminal: self.closed_terminal.count.load(Ordering::Relaxed),
            invalid_size: self.invalid_size.count.load(Ordering::Relaxed),
        }
    }

    fn decode(&self, data: &[u8]) -> Option<ConnectMetric> {
        match ConnectMetric::try_from(data) {
            Ok(event) => Some(event),
            Err(_) => {
                self.last_invalid_size.store(data.len(), Ordering::Relaxed);
                self.invalid_size.record();
                None
            }
        }
    }

    fn forward_event(&self, tx: Option<&mpsc::Sender<ConnectMetric>>, event: ConnectMetric) {
        let (closed, event) = match tx {
            Some(tx) => match tx.try_send(event) {
                Ok(()) => return,
                Err(TrySendError::Full(event)) => (false, event),
                Err(TrySendError::Closed(event)) => (true, event),
            },
            None => (true, event),
        };
        let terminal = event.status_type() == ConnectStatusType::Disabled;
        let counter = match (closed, terminal) {
            (false, false) => &self.full_active,
            (false, true) => &self.full_terminal,
            (true, false) => &self.closed_active,
            (true, true) => &self.closed_terminal,
        };
        counter.record();
    }

    #[cfg(test)]
    fn forward(&self, tx: Option<&mpsc::Sender<ConnectMetric>>, data: &[u8]) {
        if let Some(event) = self.decode(data) {
            self.forward_event(tx, event);
        }
    }

    fn warn_if_due(&self) {
        let now = self.start.elapsed().as_secs();
        // Independent budgets keep frequent active drops from hiding a lost delete.
        for (channel, report, counter) in [
            ("full", "active", &self.full_active),
            ("full", "terminal", &self.full_terminal),
            ("closed", "active", &self.closed_active),
            ("closed", "terminal", &self.closed_terminal),
        ] {
            if let Some(dropped) = counter.take_warning(now) {
                tracing::warn!(channel, report, dropped, "dropped connect metric reports");
            }
        }
        if let Some(dropped) = self.invalid_size.take_warning(now) {
            tracing::warn!(
                len = self.last_invalid_size.load(Ordering::Relaxed),
                expected = size_of::<ConnectMetric>(),
                dropped,
                "dropped nat_conn_metric_event with unexpected wire size"
            );
        }
    }
}

pub(crate) fn build_connect_ringbuf(
    map: &dyn libbpf_rs::MapCore,
    tx_slot: Arc<ArcSwapOption<mpsc::Sender<ConnectMetric>>>,
) -> Result<libbpf_rs::RingBuffer<'static>, String> {
    let drops = LazyLock::force(&CONNECT_DROPS);
    let nat_metric_callback = move |data: &[u8]| -> i32 {
        if let Some(event) = drops.decode(data) {
            drops.forward_event(tx_slot.load().as_deref(), event);
        }
        0
    };

    let mut builder = libbpf_rs::RingBufferBuilder::new();
    builder
        .add(map, nat_metric_callback)
        .map_err(|error| format!("failed to add nat_metric_events ringbuf: {error}"))?;
    builder.build().map_err(|error| format!("failed to build ringbuf: {error}"))
}

pub(crate) fn dup_epoll_async_fd(epoll_fd: i32) -> Result<AsyncFd<OwnedFd>, String> {
    let dup_fd = unsafe { libc::dup(epoll_fd) };
    if dup_fd < 0 {
        return Err(format!("failed to dup ringbuf epoll fd: {}", std::io::Error::last_os_error()));
    }
    AsyncFd::new(unsafe { OwnedFd::from_raw_fd(dup_fd) })
        .map_err(|error| format!("failed to create AsyncFd for ringbuf epoll fd: {error}"))
}

pub struct ConnectMetricEventSource {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
    tx_slot: Arc<ArcSwapOption<mpsc::Sender<ConnectMetric>>>,
}

impl ConnectMetricEventSource {
    pub fn spawn(
        paths: Arc<LandscapeMapPath>,
        connect_msg_tx: mpsc::Sender<ConnectMetric>,
    ) -> Result<Self, String> {
        let tx_slot = Arc::new(ArcSwapOption::new(Some(Arc::new(connect_msg_tx))));
        let nat_metric_events = libbpf_rs::MapHandle::from_pinned_path(&paths.nat_metric_events)
            .map_err(|error| format!("failed to open pinned nat_metric_events map: {error}"))?;
        let ringbuf = build_connect_ringbuf(&nat_metric_events, tx_slot.clone())?;
        let async_fd = dup_epoll_async_fd(ringbuf.epoll_fd())?;
        let cancel = CancellationToken::new();
        let handle = spawn_task(
            task_label::task::METRIC_EBPF_CONNECT_EVENT_SOURCE,
            run_ringbuf_loop_with(ringbuf, async_fd, cancel.clone(), || {
                CONNECT_DROPS.warn_if_due()
            }),
        );
        Ok(ConnectMetricEventSource { cancel, handle, tx_slot })
    }

    /// 替换事件流向的 channel(后续事件走新 channel)。备用演进路径:
    /// 将来引擎切换只换 tx 而不重启事件源时使用。
    pub fn attach_channel(&self, connect_msg_tx: mpsc::Sender<ConnectMetric>) {
        self.tx_slot.store(Some(Arc::new(connect_msg_tx)));
    }

    #[cfg(all(test, feature = "test-metric"))]
    pub(crate) fn test_new(
        cancel: CancellationToken,
        handle: JoinHandle<()>,
        tx_slot: Arc<ArcSwapOption<mpsc::Sender<ConnectMetric>>>,
    ) -> Self {
        ConnectMetricEventSource { cancel, handle, tx_slot }
    }
}

impl Drop for ConnectMetricEventSource {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl MetricSourceHandle for ConnectMetricEventSource {
    fn request_stop(&self) {
        self.cancel.cancel();
    }

    async fn wait_for_exit(&mut self) {
        let _ = (&mut self.handle).await;
    }

    async fn stop_with_budget(mut self: Box<Self>, budget: Duration) -> EventSourceStopOutcome {
        self.cancel.cancel();
        match timeout(budget, &mut self.handle).await {
            Ok(Ok(())) => EventSourceStopOutcome::Clean,
            Ok(Err(_)) => {
                tracing::error!("metric event source task exited with an uncaught panic");
                EventSourceStopOutcome::Panicked
            }
            Err(_) => {
                tracing::error!(
                    "timed out waiting for metric event source to exit; aborting the stuck task"
                );
                self.handle.abort();
                let _ = (&mut self.handle).await;
                EventSourceStopOutcome::Aborted
            }
        }
    }
}

/// Fallback consume period: recover if an epoll edge wakeup is lost.
const FALLBACK_CONSUME_INTERVAL: Duration = Duration::from_secs(1);

pub async fn run_ringbuf_loop(
    ringbuf: libbpf_rs::RingBuffer<'_>,
    async_fd: AsyncFd<OwnedFd>,
    cancel: CancellationToken,
) {
    run_ringbuf_loop_with(ringbuf, async_fd, cancel, || {}).await;
}

async fn run_ringbuf_loop_with(
    ringbuf: libbpf_rs::RingBuffer<'_>,
    mut async_fd: AsyncFd<OwnedFd>,
    cancel: CancellationToken,
    after_consume: impl Fn(),
) {
    let mut fallback = interval(FALLBACK_CONSUME_INTERVAL);
    fallback.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Drop the immediate first tick.
    fallback.tick().await;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                tracing::info!("ringbuf consumer loop exited on cancellation");
                return;
            }
            readable = async_fd.readable() => {
                match readable {
                    Ok(mut guard) => {
                        guard.clear_ready();
                    }
                    Err(error) => {
                        tracing::error!("ringbuf epoll fd invalid ({error}); re-creating AsyncFd");
                        match dup_epoll_async_fd(ringbuf.epoll_fd()) {
                            Ok(fresh) => async_fd = fresh,
                            Err(e) => {
                                tracing::error!("failed to re-create ringbuf AsyncFd: {e}; retrying");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                        continue;
                    }
                }
            }
            _ = fallback.tick() => {}
        }
        if let Err(error) = ringbuf.consume() {
            tracing::error!("failed to consume ringbuf events: {}", error);
        }
        after_consume();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerocopy::{FromZeros, IntoBytes};

    #[test]
    fn full_and_closed_channels_account_for_active_and_terminal_reports() {
        let counters = ConnectDropCounters::new();
        let (tx, mut rx) = mpsc::channel(1);
        let mut active = ConnectMetric {
            status: ConnectStatusType::Active.into(),
            ..ConnectMetric::new_zeroed()
        };
        let mut terminal = ConnectMetric {
            status: ConnectStatusType::Disabled.into(),
            ..active.clone()
        };

        counters.forward(Some(&tx), active.as_mut_bytes());
        assert_eq!(counters.snapshot(), ConnectMetricDrops::default());
        counters.forward(Some(&tx), active.as_mut_bytes());
        counters.forward(Some(&tx), terminal.as_mut_bytes());
        assert_eq!(rx.try_recv().unwrap().status_type(), ConnectStatusType::Active);
        assert!(rx.try_recv().is_err());
        assert_eq!(
            counters.snapshot(),
            ConnectMetricDrops {
                full_active: 1,
                full_terminal: 1,
                ..Default::default()
            }
        );

        drop(rx);
        counters.forward(Some(&tx), active.as_mut_bytes());
        counters.forward(Some(&tx), terminal.as_mut_bytes());
        assert_eq!(
            counters.snapshot(),
            ConnectMetricDrops {
                full_active: 1,
                full_terminal: 1,
                closed_active: 1,
                closed_terminal: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn warning_budget_counts_suppressed_drops_without_sleeping() {
        let drops = DropCounter::default();
        assert_eq!(drops.take_warning(0), None);
        drops.record();
        assert_eq!(drops.take_warning(0), Some(1));
        drops.record();
        drops.record();
        assert_eq!(drops.take_warning(59), None);
        assert_eq!(drops.take_warning(60), Some(3));
        assert_eq!(drops.take_warning(120), None);

        let counters = ConnectDropCounters::new();
        counters.forward(None, &[0; 3]);
        assert_eq!(counters.snapshot().invalid_size, 1);
        assert_eq!(counters.last_invalid_size.load(Ordering::Relaxed), 3);
        assert_eq!(counters.invalid_size.take_warning(0), Some(1));
    }
}
