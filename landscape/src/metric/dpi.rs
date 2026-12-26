//! Independent DPI sample source supervision (PoC).
//!
//! Deliberately separate from the connect metric source: it has its own
//! ringbuf and task, so a slow or buggy L7 parser cannot stall connect metric
//! ingestion. It still reuses the same lifecycle semantics (graceful stop with
//! a budget, backoff restart when the source exits on its own).

use std::sync::Arc;
use std::time::{Duration, Instant};

use landscape_common::service::ServiceStatus;
use landscape_ebpf::metric::{EventSourceStopOutcome, MetricSourceFactory};
use tokio_util::sync::CancellationToken;

use super::INITIAL_RETRY;
use super::MAX_RETRY;
use super::state::MetricStatusCell;

/// How long a stopping DPI source gets to drain before it is aborted.
const STOP_BUDGET: Duration = Duration::from_secs(3);

/// A source that ran at least this long counts as healthy: the restart backoff
/// resets instead of carrying the delay accumulated by earlier crash loops.
const HEALTHY_RUN: Duration = Duration::from_secs(30);

/// Run the DPI sample source until `stop`, restarting it with backoff if it
/// exits unexpectedly. Updates `status` so DPI failures are visible even though
/// this pipeline is independent of the connect/dns/self-monitor metrics.
pub(super) async fn supervise(
    factory: Arc<dyn MetricSourceFactory>,
    status: Arc<MetricStatusCell>,
    stop: CancellationToken,
) {
    if !factory.dpi_enabled() {
        status.set(ServiceStatus::Stop);
        return;
    }

    let mut delay = INITIAL_RETRY;
    loop {
        match factory.spawn_dpi() {
            Ok(Some(mut source)) => {
                tracing::info!(target: "landscape::dpi", "DPI sample source started");
                status.set(ServiceStatus::Running);
                let started = Instant::now();
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => {
                        let outcome = source.stop_with_budget(STOP_BUDGET).await;
                        if outcome != EventSourceStopOutcome::Clean {
                            tracing::warn!(target: "landscape::dpi", ?outcome, "DPI sample source stopped");
                        }
                        status.set(ServiceStatus::Stop);
                        return;
                    }
                    _ = source.wait_for_exit() => {
                        tracing::warn!(
                            target: "landscape::dpi",
                            "DPI sample source exited unexpectedly; restarting"
                        );
                        if started.elapsed() >= HEALTHY_RUN {
                            delay = INITIAL_RETRY;
                        }
                    }
                }
            }
            Ok(None) => {
                status.set(ServiceStatus::Stop);
                return;
            }
            Err(error) => {
                tracing::warn!(target: "landscape::dpi", %error, "failed to start DPI sample source");
                status.set(ServiceStatus::Failed);
            }
        }

        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                status.set(ServiceStatus::Stop);
                return;
            }
            _ = tokio::time::sleep(delay) => delay = (delay * 2).min(MAX_RETRY),
        }
    }
}
