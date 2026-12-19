use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::FutureExt;
use landscape_common::domain::wan::link::{
    LinkStateHandle, PppdRuntime, SessionIface, V4Runtime, WanV4Lease, swap_if_changed,
};
use landscape_common::service::ServiceHandle;
use landscape_common::service::ServiceStatus;
use landscape_common::utils::time::now_ms;

use super::env::{PppIpv4State, PppdChild, PppdEnv, PppdTimings};

fn pppd_runtime(state: &PppIpv4State, connected_at: Option<u64>) -> PppdRuntime {
    match state {
        PppIpv4State::Missing => PppdRuntime::Spawning,
        PppIpv4State::Partial { local, peer, .. } => {
            PppdRuntime::WaitingAddr { local: *local, peer: *peer }
        }
        PppIpv4State::Ready { local, peer, .. } => PppdRuntime::Online {
            local_ip: *local,
            peer_ip: *peer,
            connected_at: connected_at.unwrap_or_else(now_ms),
        },
    }
}

fn log_session_end(iface_name: &str, connected_at: &mut Option<u64>, reason: &str) {
    if let Some(started_at) = connected_at.take() {
        tracing::info!(
            iface = iface_name,
            connected_secs = now_ms().saturating_sub(started_at) / 1000,
            reason,
            "PPPD session ended"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffOutcome {
    Stop,
    Elapsed,
}

pub(crate) struct PppdRetryController {
    failure_count: u32,
}

impl PppdRetryController {
    pub(crate) fn new() -> Self {
        Self { failure_count: 0 }
    }

    pub(crate) fn failure_count(&self) -> u32 {
        self.failure_count
    }

    pub(crate) fn note_failure(&mut self, timings: &PppdTimings) -> Duration {
        self.failure_count = self.failure_count.saturating_add(1);
        timings.backoff(self.failure_count)
    }

    pub(crate) fn note_healthy(&mut self) {
        self.failure_count = 0;
    }
}

pub(crate) struct PppSessionHealth {
    baseline: PppIpv4State,
    saw_reset: bool,
    healthy_once: bool,
}

impl PppSessionHealth {
    pub(crate) fn new(baseline: PppIpv4State) -> Self {
        let saw_reset = !baseline.is_ready();
        Self { baseline, saw_reset, healthy_once: false }
    }

    pub(crate) fn observe(&mut self, current: &PppIpv4State) -> bool {
        if !current.is_ready() {
            self.saw_reset = true;
        }

        if !self.healthy_once && current.is_ready() && (self.saw_reset || *current != self.baseline)
        {
            self.healthy_once = true;
            return true;
        }

        false
    }

    pub(crate) fn is_healthy(&self) -> bool {
        self.healthy_once
    }
}

async fn wait_backoff(service_status: &ServiceHandle, backoff: Duration) -> BackoffOutcome {
    // Phase 2 will add an attach-iface `Up` branch here to interrupt the backoff
    // and redial immediately.
    let stop_token = service_status.stop_token();
    tokio::select! {
        _ = stop_token.cancelled() => BackoffOutcome::Stop,
        _ = tokio::time::sleep(backoff) => BackoffOutcome::Elapsed,
    }
}

async fn stop_pppd_process_async(
    child: &mut dyn PppdChild,
    ppp_iface_name: &str,
    timings: &PppdTimings,
) {
    match child.try_wait() {
        Ok(Some(status)) => {
            tracing::info!(
                "pppd process for {} already exited before stop handling: {:?}",
                ppp_iface_name,
                status
            );
            return;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!("failed to probe pppd child state for {}: {}", ppp_iface_name, e);
        }
    }

    if let Err(e) = child.signal_group(libc::SIGTERM).await {
        tracing::warn!(
            "failed to send SIGTERM to pppd process group for {}: {}",
            ppp_iface_name,
            e
        );
    }

    match tokio::time::timeout(timings.stop_grace, child.wait()).await {
        Ok(Ok(status)) => {
            tracing::info!(
                "pppd process for {} exited after SIGTERM: {:?}",
                ppp_iface_name,
                status
            );
            return;
        }
        Ok(Err(e)) => {
            tracing::warn!(
                "failed while waiting for pppd process {} to exit: {}",
                ppp_iface_name,
                e
            );
        }
        Err(_) => {
            tracing::warn!(
                "pppd process group for {} did not exit within {:?}; escalating to SIGKILL",
                ppp_iface_name,
                timings.stop_grace
            );
        }
    }

    if let Err(e) = child.signal_group(libc::SIGKILL).await {
        tracing::warn!(
            "failed to send SIGKILL to pppd process group for {}: {}",
            ppp_iface_name,
            e
        );
    }

    match tokio::time::timeout(timings.stop_kill_wait, child.wait()).await {
        Ok(Ok(status)) => {
            tracing::info!(
                "pppd process for {} exited after SIGKILL: {:?}",
                ppp_iface_name,
                status
            );
        }
        Ok(Err(e)) => {
            tracing::error!(
                "failed while waiting for pppd process {} after SIGKILL: {}",
                ppp_iface_name,
                e
            );
        }
        Err(_) => {
            tracing::error!(
                "pppd process for {} still did not exit after SIGKILL within {:?}",
                ppp_iface_name,
                timings.stop_kill_wait
            );
        }
    }
}

/// Supervises the `pppd` child process: dials, watches the acquired IPv4 address,
/// and redials on failure. Returns `false` only when the supervisor itself
/// panicked/cancelled, `true` on a graceful stop.
///
/// Withdraw stale routes during redial and always perform a final idempotent
/// cleanup on exit, including when the supervisor loop panics.
pub(crate) async fn run_pppd_supervisor(
    ppp_iface_name: String,
    as_router: bool,
    service_status: ServiceHandle,
    env: Arc<dyn PppdEnv>,
    timings: PppdTimings,
    session: Option<LinkStateHandle>,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
) -> bool {
    let graceful = AssertUnwindSafe(supervise_loop(
        ppp_iface_name.clone(),
        as_router,
        service_status,
        env.clone(),
        timings,
        session.clone(),
        v4_runtime,
    ))
    .catch_unwind()
    .await
    .unwrap_or_else(|_| {
        tracing::error!("pppd supervisor panicked");
        false
    });

    env.cleanup(&ppp_iface_name).await;
    if let Some(session) = session {
        session.session_down();
    }
    graceful
}

async fn supervise_loop(
    ppp_iface_name: String,
    as_router: bool,
    service_status: ServiceHandle,
    env: Arc<dyn PppdEnv>,
    timings: PppdTimings,
    session: Option<LinkStateHandle>,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
) -> bool {
    let mut retry = PppdRetryController::new();
    let mut ticker = tokio::time::interval(timings.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let stop_token = service_status.stop_token();

    'restart: loop {
        match service_status.current() {
            ServiceStatus::Stopping | ServiceStatus::Stop => return true,
            ServiceStatus::Failed => return false,
            _ => {}
        }

        let baseline = env.poll_addr(&ppp_iface_name).await;
        let mut last_state = baseline.clone();
        let mut health = PppSessionHealth::new(baseline);
        let startup_deadline = tokio::time::Instant::now() + timings.startup_timeout;

        tracing::info!("Starting PPPD for {}", ppp_iface_name);
        let mut child = match env.spawn(&ppp_iface_name).await {
            Ok(child) => child,
            Err(e) => {
                let backoff = retry.note_failure(&timings);
                tracing::error!(
                    "failed to start pppd: {}, retrying after {:?} (failure_count={})",
                    e,
                    backoff,
                    retry.failure_count()
                );
                swap_if_changed(
                    &v4_runtime,
                    V4Runtime::Pppd(PppdRuntime::RestartBackoff {
                        failure_count: retry.failure_count(),
                        retry_in_secs: backoff.as_secs(),
                    }),
                );
                match wait_backoff(&service_status, backoff).await {
                    BackoffOutcome::Stop => return true,
                    BackoffOutcome::Elapsed => continue 'restart,
                }
            }
        };

        swap_if_changed(&v4_runtime, V4Runtime::Pppd(PppdRuntime::Spawning));

        let mut session_started_at: Option<u64> = None;
        let mut should_stop = false;
        loop {
            tokio::select! {
                _ = stop_token.cancelled() => {
                    tracing::info!("Received stop signal for PPPD");
                    should_stop = true;
                    break;
                }
                status = child.wait() => {
                    tracing::warn!("pppd exited with status: {:?}", status);
                    break;
                }
                _ = ticker.tick() => {
                    let state = env.poll_addr(&ppp_iface_name).await;
                    if state.is_ready() {
                        if session_started_at.is_none() {
                            session_started_at = Some(now_ms());
                        }
                        if state != last_state {
                            env.on_addr_ready(&state, as_router, &ppp_iface_name).await;
                            if let (Some(session), PppIpv4State::Ready { ifindex, local, .. }) =
                                (session.as_ref(), &state)
                            {
                                session.session_up(
                                    SessionIface::new(*ifindex, ppp_iface_name.clone(), None),
                                    Some(WanV4Lease::new(*ifindex, *local)),
                                );
                            }
                        }
                    } else if state != last_state {
                        if let Some(session) = &session {
                            // A PPP device without an IPv4 lease can still carry IPv6.
                            let snapshot = session.snapshot();
                            if let PppIpv4State::Partial { ifindex, .. } = &state
                                && let Some(iface) = snapshot.session.iface()
                                && iface.ifindex == *ifindex
                            {
                                session.session_up(iface.clone(), None);
                            } else {
                                session.session_down();
                            }
                        }
                        if session_started_at.is_some() {
                            // With persist, IPCP can redial without a child exit.
                            log_session_end(&ppp_iface_name, &mut session_started_at, "address lost");
                            env.cleanup(&ppp_iface_name).await;
                        }
                    }

                    if health.observe(&state) {
                        retry.note_healthy();
                    }
                    last_state = state;
                    swap_if_changed(
                        &v4_runtime,
                        V4Runtime::Pppd(pppd_runtime(&last_state, session_started_at)),
                    );

                    if !health.is_healthy() && tokio::time::Instant::now() >= startup_deadline {
                        tracing::warn!(
                            "pppd startup timed out after {:?} without acquiring IPv4 local/peer addresses on {}",
                            timings.startup_timeout,
                            ppp_iface_name
                        );
                        break;
                    }
                }
            }
        }

        stop_pppd_process_async(child.as_mut(), &ppp_iface_name, &timings).await;
        if !should_stop && session_started_at.is_some() {
            // The child can exit before the next address poll.
            env.cleanup(&ppp_iface_name).await;
        }
        log_session_end(&ppp_iface_name, &mut session_started_at, "process exited");

        if let Some(session) = session.as_ref() {
            session.session_down();
        }

        if should_stop {
            return true;
        }

        let backoff = retry.note_failure(&timings);
        tracing::warn!(
            "pppd connection lost, retrying after {:?} (failure_count={})",
            backoff,
            retry.failure_count()
        );
        swap_if_changed(
            &v4_runtime,
            V4Runtime::Pppd(PppdRuntime::RestartBackoff {
                failure_count: retry.failure_count(),
                retry_in_secs: backoff.as_secs(),
            }),
        );
        match wait_backoff(&service_status, backoff).await {
            BackoffOutcome::Stop => return true,
            BackoffOutcome::Elapsed => {}
        }
    }
}
