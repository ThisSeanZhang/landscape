use std::sync::Arc;

use arc_swap::ArcSwap;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{
    RouteNetlinkMessage,
    link::{LinkAttribute, LinkFlags, LinkMessage},
};
use netlink_sys::AsyncSocket;
use rtnetlink::constants::RTMGRP_LINK;
use tokio::sync::watch;
use tokio::time::{Duration, Instant, sleep};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use landscape_common::domain::wan::link::{
    LinkStateHandle, PppoeRuntime, SessionAccess, SessionIface, SessionRuntime, swap_if_changed,
};
use landscape_common::net_proto::ppp::{PPPOption, PointToPoint};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_common::utils::time::now_ms;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use super::PPPoEClientConfig;
use crate::netlink::handle::create_connection_with_messages;

use super::error::PppoeError;
use super::lcp::{AUTH_PROTO_CHAP, CHAP_ALGORITHM_MD5};
use super::link::PppoeLink;
#[cfg(test)]
use super::link::SessionCtx;
use super::rx::{PppoeRx, SessionEvent};
use super::system::SessionHandle;
use super::{
    LCP_ECHO_INTERVAL, MAX_ECHO_FAILURES, MAX_NAK_LOOPS, OPT_AUTH, OPT_MAGIC, OPT_MRU, PppoeResult,
    SessionPacket, echo_reply_is_valid_liveness, send_padt, send_pppoe_session_frame,
};

pub(crate) const DEFAULT_REDIAL_BACKOFF_BASE_SECS: u64 = 5;
pub(crate) const DEFAULT_REDIAL_BACKOFF_MAX_SECS: u64 = 5 * 60;

/// Compute bounded exponential redial backoff for `retry_count` (1-indexed).
///
/// - When `base_override` is `None`: `5s -> 10s -> 20s -> 40s -> 80s -> 160s -> 300s`.
/// - When `base_override` is `Some(base)`: `base * 2^(retry_count - 1)` capped at
///   `max(300 s, base)` (so `Some(5)` matches the default 300 s ceiling, `Some(0)`
///   stays 0 s, and bases > 300 s are never shrunk below themselves).
pub(crate) fn compute_redial_backoff(base_override: Option<u64>, retry_count: u64) -> Duration {
    if retry_count == 0 {
        return Duration::ZERO;
    }
    let shift = retry_count.saturating_sub(1).min(63) as u32;
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let (base, cap) = match base_override {
        Some(base) => (base, DEFAULT_REDIAL_BACKOFF_MAX_SECS.max(base)),
        None => (DEFAULT_REDIAL_BACKOFF_BASE_SECS, DEFAULT_REDIAL_BACKOFF_MAX_SECS),
    };
    Duration::from_secs(base.saturating_mul(factor).min(cap))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackoffWaitOutcome {
    Elapsed,
    CarrierRecovered,
    Stopped,
}

/// Lock the carrier-recovery sequence baseline right before a dial attempt
/// (`discover` + `lcp::run_lcp`) starts, so any `LOWER_UP` transition occurring
/// during the dial window remains unread and wakes `wait_redial_backoff`
/// immediately.
pub(crate) fn mark_dial_attempt_carrier_baseline(carrier_wake: &mut watch::Receiver<u64>) {
    let _ = carrier_wake.borrow_and_update();
}

/// Wait for redial backoff, waking immediately on a carrier-recovery
/// transition (`LOWER_UP`) observed since the last dial baseline (or arriving
/// during sleep) or on service cancellation.
pub(crate) async fn wait_redial_backoff(
    delay: Duration,
    carrier_wake: &mut watch::Receiver<u64>,
    stop_token: &CancellationToken,
) -> BackoffWaitOutcome {
    if stop_token.is_cancelled() {
        return BackoffWaitOutcome::Stopped;
    }

    let carrier_recovered = async {
        if carrier_wake.changed().await.is_err() {
            // Watcher task stopped (e.g. netlink unavailable); fall back to timer.
            std::future::pending::<()>().await;
        }
    };

    tokio::select! {
        biased;
        _ = stop_token.cancelled() => BackoffWaitOutcome::Stopped,
        _ = carrier_recovered => BackoffWaitOutcome::CarrierRecovered,
        _ = sleep(delay) => BackoffWaitOutcome::Elapsed,
    }
}

/// Tracks physical carrier state for a single interface and fires strictly on
/// `false -> true` transitions (`LOWER_UP` / `IFLA_CARRIER = 1`), preventing
/// steady-state `RTM_NEWLINK` notifications from spin-waking the redial loop.
#[derive(Debug)]
pub(crate) struct CarrierRecoveryTracker {
    target_ifindex: u32,
    carrier_up: Option<bool>,
}

impl CarrierRecoveryTracker {
    pub(crate) fn new(target_ifindex: u32, initial_carrier_up: Option<bool>) -> Self {
        Self { target_ifindex, carrier_up: initial_carrier_up }
    }

    pub(crate) fn observe_message(
        &mut self,
        message: &NetlinkMessage<RouteNetlinkMessage>,
    ) -> bool {
        let NetlinkPayload::InnerMessage(inner) = &message.payload else {
            return false;
        };

        match inner {
            RouteNetlinkMessage::NewLink(link) if link.header.index == self.target_ifindex => {
                let next_up = extract_carrier_up(link);
                let prev = self.carrier_up.replace(next_up);
                matches!((prev, next_up), (Some(false), true))
            }
            RouteNetlinkMessage::DelLink(link) if link.header.index == self.target_ifindex => {
                self.carrier_up = Some(false);
                false
            }
            _ => false,
        }
    }
}

fn extract_carrier_up(link: &LinkMessage) -> bool {
    if !link.header.flags.contains(LinkFlags::LowerUp) {
        return false;
    }
    link.attributes
        .iter()
        .find_map(|attr| match attr {
            LinkAttribute::Carrier(c) => Some(*c != 0),
            _ => None,
        })
        .unwrap_or(true)
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// RAII handle for the background `RTMGRP_LINK` carrier-recovery watcher.
/// Dropping this guard deterministically cancels its child token (closing the
/// netlink socket and aborting `conn_task`) even when `run` exits via a fatal
/// error, external future cancellation, or panic.
pub(crate) struct CarrierRecoveryWatcher {
    rx: watch::Receiver<u64>,
    cancel_guard: Option<tokio_util::sync::DropGuard>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CarrierRecoveryWatcher {
    pub(crate) fn receiver_mut(&mut self) -> &mut watch::Receiver<u64> {
        &mut self.rx
    }

    #[cfg(test)]
    pub(crate) async fn join(&mut self) -> Result<(), tokio::task::JoinError> {
        self.task.as_mut().expect("watcher task present").await
    }
}

impl Drop for CarrierRecoveryWatcher {
    fn drop(&mut self) {
        // Cancel child token first, then abort the watcher task so both cooperative
        // exit and immediate future drop clean up the netlink connection deterministically.
        drop(self.cancel_guard.take());
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Spawn a lightweight `RTMGRP_LINK` watcher bound to a child of `stop_token`
/// with a `DropGuard` that signals `watch::Receiver<u64>` whenever `ifindex`
/// transitions from carrier-down to carrier-up (`LOWER_UP`). Degrades
/// gracefully to timer-only backoff if netlink cannot be opened.
pub(crate) fn spawn_carrier_recovery_watcher(
    ifindex: u32,
    iface_name: String,
    stop_token: &CancellationToken,
) -> CarrierRecoveryWatcher {
    let (tx, rx) = watch::channel(0u64);
    let watcher_token = stop_token.child_token();
    let cancel_guard = watcher_token.clone().drop_guard();
    let task = tokio::spawn(async move {
        let Ok((mut connection, handle, mut messages)) = create_connection_with_messages() else {
            tracing::debug!(
                iface_name = %iface_name,
                ifindex,
                "netlink carrier watcher unavailable; using timer-only PPPoE redial backoff"
            );
            return;
        };

        let addr = netlink_sys::SocketAddr::new(0, RTMGRP_LINK);
        if let Err(e) = connection.socket_mut().socket_mut().bind(&addr) {
            tracing::debug!(
                iface_name = %iface_name,
                ifindex,
                error = %e,
                "failed to bind RTMGRP_LINK for PPPoE carrier watcher; using timer-only backoff"
            );
            return;
        }

        let _conn_guard = AbortOnDrop(tokio::spawn(connection));

        let mut initial_links = handle.link().get().match_index(ifindex).execute();
        let initial_carrier_up = tokio::select! {
            biased;
            _ = watcher_token.cancelled() => {
                return;
            }
            res = initial_links.try_next() => {
                match res {
                    Ok(Some(link)) => Some(extract_carrier_up(&link)),
                    _ => None,
                }
            }
        };
        let mut tracker = CarrierRecoveryTracker::new(ifindex, initial_carrier_up);

        loop {
            tokio::select! {
                biased;
                _ = watcher_token.cancelled() => break,
                item = messages.next() => {
                    let Some((message, _)) = item else { break };
                    if tracker.observe_message(&message) {
                        tracing::info!(
                            iface_name = %iface_name,
                            ifindex,
                            "physical carrier recovered (LOWER_UP), waking PPPoE redial backoff"
                        );
                        tx.send_modify(|seq| *seq = seq.wrapping_add(1));
                    }
                }
            }
        }
    });
    CarrierRecoveryWatcher {
        rx,
        cancel_guard: Some(cancel_guard),
        task: Some(task),
    }
}

async fn shutdown_session(
    session_handle: &mut Option<SessionHandle>,
    session: Option<&LinkStateHandle>,
) {
    if let Some(session) = session {
        session.drain_session().await;
    }
    if let Some(handle) = session_handle.take() {
        handle.shutdown();
    }
}

pub async fn run(
    config: PPPoEClientConfig,
    status_rx: ServiceHandle,
    dataplane: Arc<WanLinkDataplane>,
    session: Option<LinkStateHandle>,
    session_runtime: Arc<ArcSwap<SessionRuntime>>,
    native_sessions: super::NativeSessions,
) {
    status_rx.just_change_status(ServiceStatus::Staring);

    let vlan_encap = dataplane.vlan();
    let Ok(chans) =
        landscape_ebpf::pppoe::start_on_ctrl_hub(dataplane.ctrl_hub(), config.index, vlan_encap)
            .await
    else {
        tracing::error!(
            iface_name = %config.iface_name,
            "PPPoE eBPF channel created fail"
        );
        swap_if_changed(&session_runtime, SessionRuntime::Stopped);
        status_rx.just_change_status(ServiceStatus::Failed);
        return;
    };
    let mut tx = chans.tx;
    let mut disc_rx = chans.disc_rx;
    let mut ses_rx = chans.ses_rx;

    tracing::info!(
        iface_name = %config.iface_name,
        "PPPoE client started, eBPF channel created"
    );

    let mut retry_count: u64 = 0;
    // Set when the previous attempt lost an *established* session (echo
    // failure / peer hangup / PADT / channel loss): the first redial skips
    // the backoff and dials immediately, because the BR is normally ready to
    // re-establish right away. Dial/negotiation failures keep the bounded
    // exponential backoff to avoid hammering a dead line, while physical
    // carrier recovery wakes immediately.
    let mut immediate_redial = false;
    let mut session_handle: Option<SessionHandle> = None;
    let stop_token = status_rx.stop_token();
    let mut carrier_watcher =
        spawn_carrier_recovery_watcher(config.index, config.iface_name.clone(), &stop_token);

    loop {
        if retry_count > 0 && !(immediate_redial && retry_count == 1) {
            let delay = compute_redial_backoff(config.redial_backoff_base_secs, retry_count);
            swap_if_changed(
                &session_runtime,
                SessionRuntime::Pppoe(PppoeRuntime::RedialBackoff {
                    retry_count,
                    retry_in_secs: delay.as_secs(),
                }),
            );
            match wait_redial_backoff(delay, carrier_watcher.receiver_mut(), &stop_token).await {
                BackoffWaitOutcome::Elapsed => {}
                BackoffWaitOutcome::CarrierRecovered => {
                    tracing::info!(
                        iface_name = %config.iface_name,
                        previous_retry_count = retry_count,
                        "carrier recovered during backoff, redialing immediately"
                    );
                    retry_count = 0;
                }
                BackoffWaitOutcome::Stopped => {
                    shutdown_session(&mut session_handle, session.as_ref()).await;
                    status_rx.just_change_status(ServiceStatus::Stop);
                    break;
                }
            }
        } else if retry_count > 0 {
            tracing::info!(
                iface_name = %config.iface_name,
                "redialing immediately after session drop"
            );
        }

        if disc_rx.is_closed() || ses_rx.is_closed() {
            match landscape_ebpf::pppoe::start_on_ctrl_hub(
                dataplane.ctrl_hub(),
                config.index,
                vlan_encap,
            )
            .await
            {
                Ok(new_chans) => {
                    tx = new_chans.tx;
                    disc_rx = new_chans.disc_rx;
                    ses_rx = new_chans.ses_rx;
                }
                Err(_) => {
                    tracing::error!(
                        iface_name = %config.iface_name,
                        "PPPoE eBPF channel recreate failed"
                    );
                    immediate_redial = false;
                    retry_count += 1;
                    continue;
                }
            }
        }

        let mut rx = PppoeRx::split(&mut disc_rx, &mut ses_rx);
        rx.drain_session();
        let mut link = PppoeLink::new();

        swap_if_changed(&session_runtime, SessionRuntime::Pppoe(PppoeRuntime::Dialing));
        // Lock the carrier sequence baseline before starting the dial round so
        // any LOWER_UP recovery observed during discovery/LCP is never discarded
        // when transitioning into wait_redial_backoff.
        mark_dial_attempt_carrier_baseline(carrier_watcher.receiver_mut());
        let dial = async {
            let ctx = link.discover(&config, &mut rx, &mut tx, &status_rx).await?;
            super::lcp::run_lcp(&config, &ctx, &mut rx, &mut link, &mut tx, &status_rx).await
        };
        let lcp_result = match dial.await {
            Ok(r) => {
                retry_count = 0;
                r
            }
            Err(e) if e.is_fatal() => {
                tracing::error!(
                    iface_name = %config.iface_name,
                    error = %e,
                    "LCP phase fatal error, exiting"
                );
                teardown_half_open_session(&config, &link, &e, &mut tx).await;
                shutdown_session(&mut session_handle, session.as_ref()).await;
                status_rx.just_change_status(ServiceStatus::Failed);
                break;
            }
            Err(e @ PppoeError::ServiceStopped) => {
                teardown_half_open_session(&config, &link, &e, &mut tx).await;
                shutdown_session(&mut session_handle, session.as_ref()).await;
                status_rx.just_change_status(ServiceStatus::Stop);
                break;
            }
            Err(e) => {
                tracing::warn!(
                    iface_name = %config.iface_name,
                    error = %e,
                    "LCP phase error, retrying"
                );
                teardown_half_open_session(&config, &link, &e, &mut tx).await;
                shutdown_session(&mut session_handle, session.as_ref()).await;
                // Same peer-teardown rule as the negotiation phase below:
                // a PADT closing a not-yet-negotiated session is not a
                // line failure either.
                immediate_redial = redial_immediately_after(&e);
                retry_count += 1;
                continue;
            }
        };

        tracing::info!(
            iface_name = %config.iface_name,
            session_id = lcp_result.session_id,
            server_mac = ?lcp_result.server_mac,
            our_mru = lcp_result.mru,
            our_magic = format_args!("0x{:08x}", lcp_result.magic_number),
            peer_mru = lcp_result.peer_mru,
            peer_magic = format_args!("0x{:08x}", lcp_result.peer_magic),
            auth_type = format_args!("0x{:04x}", lcp_result.auth_type),
            "LCP phase completed"
        );

        swap_if_changed(&session_runtime, SessionRuntime::Pppoe(PppoeRuntime::Negotiating));
        let nego_result = match super::negotiation::run_with_io(
            &config,
            &lcp_result,
            &mut tx,
            &mut rx,
            &mut link,
            &status_rx,
        )
        .await
        {
            Ok(r) => r,
            Err(e) if e.is_fatal() => {
                tracing::error!(
                    iface_name = %config.iface_name,
                    error = %e,
                    "Negotiation phase fatal error, exiting"
                );
                teardown_negotiating_session(&config, &lcp_result, &e, &mut tx).await;
                shutdown_session(&mut session_handle, session.as_ref()).await;
                status_rx.just_change_status(ServiceStatus::Failed);
                break;
            }
            Err(PppoeError::ServiceStopped) => {
                send_terminate_and_padt(&config, &lcp_result, &mut tx).await;
                shutdown_session(&mut session_handle, session.as_ref()).await;
                status_rx.just_change_status(ServiceStatus::Stop);
                break;
            }
            Err(e) => {
                tracing::warn!(
                    iface_name = %config.iface_name,
                    error = %e,
                    "Negotiation phase error, retrying"
                );
                teardown_negotiating_session(&config, &lcp_result, &e, &mut tx).await;
                shutdown_session(&mut session_handle, session.as_ref()).await;
                // A peer-initiated teardown (PADT / LCP Terminate) during
                // negotiation is not a dial failure: the first redial
                // skips the backoff, same as a dropped established
                // session.  (The retry_count == 1 gate keeps a BR that
                // always PADTs new sessions from being hammered.)
                immediate_redial = redial_immediately_after(&e);
                retry_count += 1;
                continue;
            }
        };

        tracing::info!(
            iface_name = %config.iface_name,
            client_ip = %nego_result.client_ip,
            server_ip = %nego_result.server_ip,
            ipv6cp_client_id = ?nego_result.ipv6cp_client_id,
            ipv6cp_server_id = ?nego_result.ipv6cp_server_id,
            session_id = lcp_result.session_id,
            "PPPoE session established, negotiation phase completed"
        );

        shutdown_session(&mut session_handle, session.as_ref()).await;

        match super::system::create_session(
            &config,
            &lcp_result,
            &nego_result,
            &dataplane,
            &native_sessions,
        )
        .await
        {
            Ok(handle) => {
                session_handle = Some(handle);
                swap_if_changed(
                    &session_runtime,
                    SessionRuntime::Pppoe(PppoeRuntime::Online {
                        local_ip: nego_result.client_ip,
                        peer_ip: nego_result.server_ip,
                        session_id: lcp_result.session_id,
                        connected_at: now_ms(),
                    }),
                );
                if let Some(session) = session.as_ref() {
                    session.session_up(
                        SessionIface::new(
                            config.index,
                            config.iface_name.clone(),
                            Some(config.iface_mac),
                        )
                        .with_ppp(
                            SessionAccess::NativePppoe,
                            nego_result.client_ip,
                            nego_result.server_ip,
                        )
                        .with_v6_linklocal(
                            session_handle
                                .as_ref()
                                .and_then(|handle| handle.ipv6cp_client_linklocal),
                        )
                        .with_mtu(session_handle.as_ref().map(|handle| handle.mtu)),
                        None,
                    );
                }
                if !status_rx.is_running() {
                    status_rx.just_change_status(ServiceStatus::Running);
                }
                tracing::info!(
                    iface_name = %config.iface_name,
                    "PPPoE eBPF and system state applied, session is fully established"
                );
            }
            Err(e) => {
                tracing::error!(
                    iface_name = %config.iface_name,
                    error = %e,
                    "Failed to apply eBPF/system state, session cannot proceed"
                );
                // Session negotiated but system setup failed — tell the BR we
                // are going away before cleaning up.
                send_terminate_and_padt(&config, &lcp_result, &mut tx).await;
                status_rx.just_change_status(ServiceStatus::Failed);
                break;
            }
        }

        retry_count = 0;

        match keepalive_with_io(
            &config,
            &lcp_result,
            nego_result.echo_req_id,
            &mut tx,
            &mut rx,
            &mut link,
            &status_rx,
        )
        .await
        {
            Ok(()) => {
                shutdown_session(&mut session_handle, session.as_ref()).await;
                status_rx.just_change_status(ServiceStatus::Stop);
                break;
            }
            Err(PppoeError::ServiceStopped) => {
                shutdown_session(&mut session_handle, session.as_ref()).await;
                status_rx.just_change_status(ServiceStatus::Stop);
                break;
            }
            Err(e) => {
                tracing::warn!(
                    iface_name = %config.iface_name,
                    error = %e,
                    "Keepalive lost, reconnecting"
                );
                // pppd's PPPoEDisconnectDevice sends PADT on every teardown
                // path so the BR frees the session; after a received PADT
                // the session is already closed (RFC 2516 §5.6).
                if !matches!(e, PppoeError::PadtReceived) {
                    let _ = send_padt(
                        &lcp_result.server_mac,
                        config.iface_mac,
                        lcp_result.session_id,
                        &mut tx,
                    )
                    .await;
                }
                shutdown_session(&mut session_handle, session.as_ref()).await;
                // An established session lost to echo failure / peer hangup
                // / PADT redials immediately (see redial_immediately_after);
                // other keepalive errors (channel loss) keep the existing
                // immediate-retry behaviour.
                immediate_redial =
                    matches!(e, PppoeError::ChannelClosed) || redial_immediately_after(&e);
                retry_count += 1;
                continue;
            }
        }
    }

    swap_if_changed(&session_runtime, SessionRuntime::Stopped);
}

/// Test compatibility entry point: keepalive over a single merged frame
/// channel (the pre-split client API).
#[cfg(test)]
pub(crate) async fn keepalive(
    config: &PPPoEClientConfig,
    lcp: &super::lcp::LcpPhaseResult,
    initial_echo_id: u8,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    status_rx: &ServiceHandle,
) -> PppoeResult<()> {
    let ctx = SessionCtx {
        session_id: lcp.session_id,
        server_mac: lcp.server_mac.clone(),
    };
    let mut link = PppoeLink::for_session(&ctx);
    let mut io = PppoeRx::merged(rx);
    keepalive_with_io(config, lcp, initial_echo_id, tx, &mut io, &mut link, status_rx).await
}

pub(crate) async fn keepalive_with_io(
    config: &PPPoEClientConfig,
    lcp: &super::lcp::LcpPhaseResult,
    initial_echo_id: u8,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    status_rx: &ServiceHandle,
) -> PppoeResult<()> {
    let mut echo_req_id: u8 = initial_echo_id;
    let mut echo_failures: u8 = 0;
    // Consecutive unanswered Naks sent while answering peer LCP
    // renegotiation requests (pppd `nakloops`).
    let mut renego_nak_loops: u8 = 0;

    let payload = PointToPoint::gen_echo_request_with_magic(echo_req_id, lcp.magic_number);
    send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, payload, tx)
        .await?;
    echo_failures += 1;
    echo_req_id = echo_req_id.wrapping_add(1);

    let echo_interval = config.lcp_echo_interval.unwrap_or(LCP_ECHO_INTERVAL);

    let echo_sleep = sleep(Duration::from_secs(0));
    tokio::pin!(echo_sleep);
    echo_sleep.as_mut().reset(Instant::now() + Duration::from_secs(echo_interval));

    let stop_token = status_rx.stop_token();

    loop {
        tokio::select! {
            _ = stop_token.cancelled() => {
                // Graceful hangup: tell the peer we are going away instead of
                // vanishing silently, then wait (bounded) for the Terminate-Ack
                // so the frame is actually flushed to the wire.
                let term = PointToPoint::get_termination_request(echo_req_id).convert_to_payload();
                if send_pppoe_session_frame(
                    &lcp.server_mac, config.iface_mac, lcp.session_id, term, tx,
                )
                .await
                .is_ok()
                {
                    let ack_wait = sleep(Duration::from_secs(2));
                    tokio::pin!(ack_wait);
                    loop {
                        tokio::select! {
                            _ = &mut ack_wait => break,
                            event = rx.next_event(link) => {
                                let Some(SessionEvent::Frame(raw)) = event else { break };
                                if let Some(SessionPacket::Ppp(ppp)) =
                                    super::parse_session_packet(&raw, lcp.session_id, &lcp.server_mac)
                                    && ppp.is_lcp_config() && ppp.is_termination_ack() {
                                        break;
                                    }
                            }
                        }
                    }
                }
                // Close the PPPoE session itself (RFC 2516 §5.6) so the BR
                // frees it immediately.
                let _ = send_padt(&lcp.server_mac, config.iface_mac, lcp.session_id, tx).await;
                return Err(PppoeError::ServiceStopped);
            }
            event = rx.next_event(link) => {
                let raw = match event {
                    None => return Err(PppoeError::ChannelClosed),
                    Some(SessionEvent::LinkDown) => return Err(PppoeError::PadtReceived),
                    Some(SessionEvent::Frame(raw)) => raw,
                };

                let ppp = match super::parse_session_packet(&raw, lcp.session_id, &lcp.server_mac) {
                    Some(SessionPacket::Padt) => {
                        // RFC 2516 §5.6: the session is terminated — no
                        // point waiting for echo timeouts.
                        tracing::warn!(
                            iface = %config.iface_name,
                            session_id = lcp.session_id,
                            "received PADT, session terminated by peer"
                        );
                        return Err(PppoeError::PadtReceived);
                    }
                    Some(SessionPacket::Ppp(ppp)) => ppp,
                    None => { continue; }
                };

                if ppp.is_lcp_config() {
                    if ppp.is_echo_request() {
                        // A peer Echo-Request is one-way liveness evidence only:
                        // it does not prove the peer can hear us, so it must
                        // not reset the echo failure count (pppd semantics).
                        let reply = ppp.gen_reply_with_magic(lcp.magic_number);
                        send_pppoe_session_frame(
                            &lcp.server_mac, config.iface_mac, lcp.session_id, reply, tx,
                        ).await?;
                    } else if ppp.is_echo_reply() {
                        if echo_reply_is_valid_liveness(&ppp, lcp.magic_number) {
                            echo_failures = 0;
                        } else if echo_reply_has_own_magic(&ppp, lcp.magic_number) {
                            // RFC 1661 §6.4: the peer echoed our own magic
                            // number back — the link is looped, so this
                            // reply must not count as liveness.
                            tracing::error!(
                                iface = %config.iface_name,
                                "echo reply carries our own magic number, link is looped"
                            );
                        } else {
                            // RFC 1661 §5.4: no well-formed Magic-Number —
                            // not liveness evidence.
                            tracing::warn!(
                                iface = %config.iface_name,
                                "malformed echo reply ignored (bad Magic-Number)"
                            );
                        }
                    } else if ppp.is_termination() {
                        tracing::warn!(
                            iface = %config.iface_name,
                            "peer sent LCP termination request"
                        );
                        let ack = ppp.get_termination_ack();
                        send_pppoe_session_frame(
                            &lcp.server_mac, config.iface_mac, lcp.session_id, ack, tx,
                        ).await?;
                        return Err(PppoeError::PeerTerminated);
                    } else if ppp.is_termination_ack() {
                        return Err(PppoeError::PeerTerminated);
                    } else if ppp.is_request() {
                        // The peer wants to (re)negotiate LCP options while
                        // Established — answer instead of ignoring it, so
                        // the peer does not tear the session down.
                        handle_lcp_renegotiation_request(
                            config,
                            lcp,
                            &mut renego_nak_loops,
                            &ppp,
                            tx,
                        )
                        .await?;
                    }
                }
            }
            _ = &mut echo_sleep => {
                let payload = PointToPoint::gen_echo_request_with_magic(
                    echo_req_id, lcp.magic_number,
                );
                send_pppoe_session_frame(
                    &lcp.server_mac, config.iface_mac, lcp.session_id, payload, tx,
                ).await?;
                echo_failures += 1;
                if echo_failures > MAX_ECHO_FAILURES {
                    return Err(PppoeError::EchoFailed(echo_failures));
                }
                echo_req_id = echo_req_id.wrapping_add(1);
                echo_sleep.as_mut().reset(
                    Instant::now() + Duration::from_secs(echo_interval)
                );
            }
        }
    }
}

/// Best-effort goodbye for a session being torn down without the keepalive
/// graceful-stop handshake: an LCP Terminate-Request followed by a PPPoE PADT
/// (RFC 2516 §5.6) so the BR frees the session instead of keeping it around
/// until its own echo timeouts fire.
async fn send_terminate_and_padt(
    config: &PPPoEClientConfig,
    lcp: &super::lcp::LcpPhaseResult,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    let term = PointToPoint::get_termination_request(0).convert_to_payload();
    let _ =
        send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, term, tx).await;
    let _ = send_padt(&lcp.server_mac, config.iface_mac, lcp.session_id, tx).await;
}

/// Free a PPPoE session confirmed by PADS when the LCP phase ends before
/// reaching `Opened`: LCP itself is not up yet (so no LCP Terminate-Request is
/// sent), only a best-effort PPPoE PADT when the peer has not already sent one.
pub(crate) async fn teardown_half_open_session(
    config: &PPPoEClientConfig,
    link: &PppoeLink,
    err: &PppoeError,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    if let Some(ctx) = link.session()
        && should_send_padt(err)
    {
        let _ = send_padt(&ctx.server_mac, config.iface_mac, ctx.session_id, tx).await;
    }
}

/// Tear down an LCP-Opened session when the negotiation phase fails.
pub(crate) async fn teardown_negotiating_session(
    config: &PPPoEClientConfig,
    lcp: &super::lcp::LcpPhaseResult,
    err: &PppoeError,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    if should_send_terminate(err) {
        send_terminate_and_padt(config, lcp, tx).await;
    } else if should_send_padt(err) {
        // The peer closed LCP itself (Terminate-Ack was already sent by the
        // negotiation phase); only the PPPoE session still needs freeing.
        let _ = send_padt(&lcp.server_mac, config.iface_mac, lcp.session_id, tx).await;
    }
}

/// Whether the LCP Terminate-Request half of the goodbye is appropriate
/// when the negotiation phase fails with `e`: not after the peer already
/// closed LCP (its Terminate-Request was answered with a Terminate-Ack by
/// the failed phase) and not after a PADT (RFC 2516 §5.6 forbids further
/// traffic on a PADT-terminated session).
fn should_send_terminate(e: &PppoeError) -> bool {
    !matches!(e, PppoeError::PadtReceived | PppoeError::PeerTerminated)
}

/// Whether a PPPoE PADT should still be sent so the BR frees the session:
/// pppd's PPPoEDisconnectDevice sends PADT on every teardown path, so an
/// LCP-terminated session still gets one. Only a received PADT means the
/// PPPoE session is already gone — nothing may follow it.
fn should_send_padt(e: &PppoeError) -> bool {
    !matches!(e, PppoeError::PadtReceived)
}

/// Whether an error from a dial phase (LCP or negotiation) means the
/// session was lost rather than the dial failing: peer teardown (PADT /
/// LCP Terminate) or an established-session echo failure. The BR is
/// normally ready to re-establish right away, so the first redial skips
/// the backoff. The `retry_count == 1` gate at the top of the run loop
/// still keeps a BR that always tears down new sessions from being
/// hammered.
fn redial_immediately_after(e: &PppoeError) -> bool {
    matches!(e, PppoeError::PadtReceived | PppoeError::PeerTerminated | PppoeError::EchoFailed(_))
}

/// RFC 1661 §6.4: an Echo-Reply whose Magic-Number equals our own indicates
/// a looped link. Returns `true` when the reply is such a loop indication.
fn echo_reply_has_own_magic(ppp: &PointToPoint, own_magic: u32) -> bool {
    ppp.payload.len() >= 4
        && u32::from_be_bytes([ppp.payload[0], ppp.payload[1], ppp.payload[2], ppp.payload[3]])
            == own_magic
}

/// Answer an LCP Config-Request received while Established (RFC 1661
/// renegotiation): Ack when every recognized option matches the values we
/// negotiated; Nak recognized options that differ, suggesting the
/// established values; Reject unrecognized or malformed options outright
/// (RFC 1661 §5.4 — a Reject takes precedence over a Nak).
///
/// Known limitation: `PPPOption::from_bytes` stops at a truncated option at
/// the end of the payload, so trailing garbage beyond the last parseable
/// option is ignored.
async fn handle_lcp_renegotiation_request(
    config: &PPPoEClientConfig,
    lcp: &super::lcp::LcpPhaseResult,
    nak_loops: &mut u8,
    ppp: &PointToPoint,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    // pppd-aligned loop avoidance (RFC 1661 §4.5): once MAX_NAK_LOOPS
    // consecutive Naks went unanswered, disagreeing options are escalated
    // to Configure-Reject (pppd's `reject_if_disagree`) so a renegotiation
    // that never converges cannot ping-pong forever. The counter resets on
    // every Ack.
    let reject_if_disagree = *nak_loops >= MAX_NAK_LOOPS;

    let mut nak_options: Vec<u8> = Vec::new();
    let mut reject_options: Vec<u8> = Vec::new();
    for op in PPPOption::from_bytes(&ppp.payload) {
        match op.t {
            // Known options with an illegal length are malformed and are
            // refused like unrecognized ones. The auth option is only
            // malformed when it cannot even carry the protocol (pppd
            // lcp.c:1594-1603 rejects `cilen < CILEN_SHORT` only); CHAP
            // additionally requires its algorithm byte (RFC 1994 §4.1,
            // read by pppd at lcp.c:1647).
            OPT_MRU if op.data.len() != 2 => reject_options.extend(op.convert_to_payload()),
            OPT_AUTH if op.data.len() < 2 => reject_options.extend(op.convert_to_payload()),
            OPT_AUTH
                if u16::from_be_bytes([op.data[0], op.data[1]]) == AUTH_PROTO_CHAP
                    && op.data.len() < 3 =>
            {
                reject_options.extend(op.convert_to_payload())
            }
            OPT_MAGIC if op.data.len() != 4 => reject_options.extend(op.convert_to_payload()),
            OPT_MRU => {
                let mru = u16::from_be_bytes([op.data[0], op.data[1]]);
                if mru != lcp.peer_mru {
                    if reject_if_disagree {
                        reject_options.extend(op.convert_to_payload());
                    } else {
                        nak_options.extend([OPT_MRU, 4]);
                        nak_options.extend(lcp.peer_mru.to_be_bytes());
                    }
                }
            }
            // pppd semantics (lcp.c:1618-1663): a well-formed request for
            // the established auth is Acked. A mid-session change of the
            // protocol — or, for CHAP, of the algorithm — cannot be
            // honored (authentication already ran), so it is Naked with
            // the established values. CHAP is suggested in its 5-byte
            // form including the algorithm (pppd's `CILEN_CHAP`),
            // falling back to MD5 when the established option omitted it.
            OPT_AUTH => {
                let auth = u16::from_be_bytes([op.data[0], op.data[1]]);
                let algorithm = op.data.get(2).copied();
                let differs = auth != lcp.auth_type
                    || (auth == AUTH_PROTO_CHAP && algorithm != lcp.auth_algorithm);
                if differs {
                    if reject_if_disagree {
                        reject_options.extend(op.convert_to_payload());
                    } else if lcp.auth_type == AUTH_PROTO_CHAP {
                        nak_options.extend([OPT_AUTH, 5]);
                        nak_options.extend(lcp.auth_type.to_be_bytes());
                        nak_options.push(lcp.auth_algorithm.unwrap_or(CHAP_ALGORITHM_MD5));
                    } else {
                        nak_options.extend([OPT_AUTH, 4]);
                        nak_options.extend(lcp.auth_type.to_be_bytes());
                    }
                }
            }
            // pppd semantics (lcp.c:1727-1749): any peer magic different
            // from our own is fine and must be Acked — the peer picks a
            // fresh random magic on every renegotiation. Only a magic
            // equal to ours means the link is looped (RFC 1661 §6.4) and
            // is Naked with a different suggestion. Magic is exempt from
            // the reject_if_disagree escalation (lcp.c:1824-1826).
            OPT_MAGIC => {
                let magic = u32::from_be_bytes([op.data[0], op.data[1], op.data[2], op.data[3]]);
                if magic == lcp.magic_number {
                    // The `| 1` keeps the suggestion non-zero: a zero
                    // Magic-Number means the option is not negotiated.
                    nak_options.extend([OPT_MAGIC, 6]);
                    nak_options.extend((!lcp.magic_number | 1).to_be_bytes());
                }
            }
            // Unrecognized options must be refused (RFC 1661 §5.4).
            _ => reject_options.extend(op.convert_to_payload()),
        }
    }

    let reply = if !reject_options.is_empty() {
        tracing::warn!(
            iface = %config.iface_name,
            "refusing peer LCP renegotiation options (unrecognized/malformed or Nak cap reached)"
        );
        ppp.gen_reject(reject_options)
    } else if nak_options.is_empty() {
        tracing::info!(
            iface = %config.iface_name,
            "acknowledged peer LCP renegotiation request"
        );
        *nak_loops = 0;
        ppp.gen_ack()
    } else {
        tracing::warn!(
            iface = %config.iface_name,
            "peer LCP renegotiation differs from established config, sending Nak"
        );
        *nak_loops = nak_loops.saturating_add(1);
        ppp.gen_nak(nak_options)
    };
    send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, reply, tx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goodbye_terminate_is_not_sent_after_peer_initiated_teardown() {
        assert!(!should_send_terminate(&PppoeError::PadtReceived));
        assert!(!should_send_terminate(&PppoeError::PeerTerminated));
    }

    #[test]
    fn goodbye_terminate_is_sent_for_other_negotiation_failures() {
        assert!(should_send_terminate(&PppoeError::ServiceStopped));
        assert!(should_send_terminate(&PppoeError::LcpTimeout));
        assert!(should_send_terminate(&PppoeError::EchoFailed(6)));
        assert!(should_send_terminate(&PppoeError::ChannelClosed));
        assert!(should_send_terminate(&PppoeError::Ipv6cpRejected));
        assert!(should_send_terminate(&PppoeError::SendError("x".into())));
    }

    #[test]
    fn goodbye_padt_is_sent_after_lcp_termination_but_not_after_padt() {
        // pppd sends PADT on every teardown path; only a received PADT has
        // already closed the PPPoE session.
        assert!(should_send_padt(&PppoeError::PeerTerminated));
        assert!(!should_send_padt(&PppoeError::PadtReceived));
        assert!(should_send_padt(&PppoeError::EchoFailed(6)));
        assert!(should_send_padt(&PppoeError::ChannelClosed));
    }

    #[test]
    fn session_drops_skip_the_first_backoff() {
        assert!(redial_immediately_after(&PppoeError::PadtReceived));
        assert!(redial_immediately_after(&PppoeError::PeerTerminated));
        assert!(redial_immediately_after(&PppoeError::EchoFailed(6)));
    }

    #[test]
    fn dial_failures_keep_the_backoff() {
        assert!(!redial_immediately_after(&PppoeError::LcpTimeout));
        assert!(!redial_immediately_after(&PppoeError::DiscoveryTimeout));
        assert!(!redial_immediately_after(&PppoeError::DiscoveryRejected("x".into())));
        assert!(!redial_immediately_after(&PppoeError::AuthFailed("x".into())));
        assert!(!redial_immediately_after(&PppoeError::ChannelClosed));
    }

    #[test]
    fn default_redial_backoff_is_bounded_exponential() {
        let seq: Vec<u64> =
            (0..=9).map(|attempt| compute_redial_backoff(None, attempt).as_secs()).collect();
        assert_eq!(seq, vec![0, 5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(
            compute_redial_backoff(None, u64::MAX).as_secs(),
            DEFAULT_REDIAL_BACKOFF_MAX_SECS
        );
    }

    #[test]
    fn explicit_redial_backoff_base_is_respected_and_bounded() {
        assert_eq!(compute_redial_backoff(Some(0), 1), Duration::ZERO);
        assert_eq!(compute_redial_backoff(Some(0), 50), Duration::ZERO);

        // Explicit Some(5) aligns identically with default None (300 s ceiling, no 6x regression).
        let five_sec: Vec<u64> =
            (1..=9).map(|attempt| compute_redial_backoff(Some(5), attempt).as_secs()).collect();
        assert_eq!(five_sec, vec![5, 10, 20, 40, 80, 160, 300, 300, 300]);

        let one_sec: Vec<u64> =
            (1..=11).map(|attempt| compute_redial_backoff(Some(1), attempt).as_secs()).collect();
        assert_eq!(one_sec, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);

        let fifteen_sec: Vec<u64> =
            (1..=7).map(|attempt| compute_redial_backoff(Some(15), attempt).as_secs()).collect();
        assert_eq!(fifteen_sec, vec![15, 30, 60, 120, 240, 300, 300]);

        // An explicit base larger than the 300 s default cap is not shrunk below itself.
        assert_eq!(compute_redial_backoff(Some(600), 1).as_secs(), 600);
        assert_eq!(compute_redial_backoff(Some(600), 5).as_secs(), 600);
    }

    fn link_msg(
        ifindex: u32,
        flags: LinkFlags,
        carrier: Option<u8>,
        del: bool,
    ) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut link = LinkMessage::default();
        link.header.index = ifindex;
        link.header.flags = flags;
        if let Some(c) = carrier {
            link.attributes.push(LinkAttribute::Carrier(c));
        }
        if del {
            NetlinkMessage::from(RouteNetlinkMessage::DelLink(link))
        } else {
            NetlinkMessage::from(RouteNetlinkMessage::NewLink(link))
        }
    }

    #[test]
    fn carrier_recovery_tracker_triggers_only_on_down_to_up_edge_for_target_ifindex() {
        let mut tracker = CarrierRecoveryTracker::new(7, None);

        // First observation UP (steady state) must not trigger a spurious wake.
        assert!(!tracker.observe_message(&link_msg(
            7,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(1),
            false
        )));
        // Repeated steady-state UP updates must not spin-wake.
        assert!(!tracker.observe_message(&link_msg(
            7,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(1),
            false
        )));
        // Foreign interface down->up must be ignored.
        assert!(!tracker.observe_message(&link_msg(99, LinkFlags::Up, Some(0), false)));
        assert!(!tracker.observe_message(&link_msg(
            99,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(1),
            false
        )));

        // Target carrier drops: records false, does not wake.
        assert!(!tracker.observe_message(&link_msg(7, LinkFlags::Up, Some(0), false)));
        // Repeated down events do not wake.
        assert!(!tracker.observe_message(&link_msg(7, LinkFlags::Up, Some(0), false)));
        // Target carrier recovers (false -> true): MUST wake.
        assert!(tracker.observe_message(&link_msg(
            7,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(1),
            false
        )));
        // Subsequent steady-state UP updates do not re-trigger.
        assert!(!tracker.observe_message(&link_msg(
            7,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(1),
            false
        )));

        // Link deletion resets state to down, so recreating with LowerUp triggers recovery.
        assert!(!tracker.observe_message(&link_msg(7, LinkFlags::empty(), None, true)));
        assert!(tracker.observe_message(&link_msg(
            7,
            LinkFlags::Up | LinkFlags::LowerUp,
            None,
            false
        )));

        // Tracker seeded with initial carrier_up = Some(false) wakes on the very first LOWER_UP.
        let mut initially_down = CarrierRecoveryTracker::new(11, Some(false));
        assert!(initially_down.observe_message(&link_msg(
            11,
            LinkFlags::Up | LinkFlags::LowerUp,
            None,
            false
        )));

        // Admin-down on VLAN/veth/virtio often keeps IFLA_CARRIER=1 while clearing
        // IFF_LOWER_UP; the down->up transition MUST still wake on LOWER_UP recovery.
        let mut admin_flap = CarrierRecoveryTracker::new(12, Some(true));
        assert!(!admin_flap.observe_message(&link_msg(12, LinkFlags::empty(), Some(1), false)));
        // Contradictory LowerUp with Carrier=0 stays down.
        assert!(!admin_flap.observe_message(&link_msg(
            12,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(0),
            false
        )));
        assert!(admin_flap.observe_message(&link_msg(
            12,
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(1),
            false
        )));
    }
}
