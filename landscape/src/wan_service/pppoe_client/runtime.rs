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
use landscape_common::net_proto::ppp::PointToPoint;
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_common::utils::time::now_ms;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use super::PPPoEClientConfig;
use crate::netlink::handle::create_connection_with_messages;

use super::driver::{Driver, Transition};
use super::error::PppoeError;
use super::link::{PppoeLink, SessionCtx};
use super::ppp::PppSession;
use super::rx::PppoeRx;
use super::system::SessionHandle;
use super::{send_padt, send_pppoe_session_frame};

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
/// (discovery and LCP) starts, so any `LOWER_UP` transition occurring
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
        let result = link.discover(&config, &mut rx, &mut tx, &status_rx).await;
        let err = match result {
            Err(err) => {
                teardown_half_open_session(&config, &link, &err, &mut tx).await;
                err
            }
            Ok(ctx) => {
                let mut driver = Driver {
                    config: &config,
                    ctx: &ctx,
                    tx: &mut tx,
                    rx: &mut rx,
                    link: &mut link,
                    stop: stop_token.clone(),
                };
                let mut ppp = PppSession::start(
                    &config,
                    rand::random::<u32>().max(1),
                    Instant::now().into_std(),
                );
                let err = loop {
                    match driver.next(&mut ppp).await {
                        Err(e) => break e,
                        Ok(Transition::Opened(lcp)) => {
                            tracing::info!(
                                iface = %config.iface_name, sid = ctx.session_id, mtu = lcp.mtu(),
                                peer_magic = lcp.peer.magic, auth = ?lcp.peer.auth, "LCP opened"
                            );
                            swap_if_changed(
                                &session_runtime,
                                SessionRuntime::Pppoe(PppoeRuntime::Negotiating),
                            );
                        }
                        Ok(Transition::Down) => {
                            // LCP restart: withdraw only the upper layers. Keep the
                            // SID, control channels and queued session frames intact.
                            tracing::info!(iface = %config.iface_name, sid = ctx.session_id, "restarting LCP");
                            swap_if_changed(
                                &session_runtime,
                                SessionRuntime::Pppoe(PppoeRuntime::Negotiating),
                            );
                            if session_handle.is_some() {
                                shutdown_session(&mut session_handle, session.as_ref()).await;
                            }
                        }
                        Ok(Transition::Online(negotiated)) => {
                            let nego_result = &negotiated.network;
                            let handle = match super::system::create_session(
                                &config,
                                &ctx,
                                &negotiated,
                                &dataplane,
                                &native_sessions,
                            )
                            .await
                            {
                                Ok(handle) => handle,
                                Err(e) => break e,
                            };
                            retry_count = 0;
                            swap_if_changed(
                                &session_runtime,
                                SessionRuntime::Pppoe(PppoeRuntime::Online {
                                    local_ip: nego_result.client_ip,
                                    peer_ip: nego_result.server_ip,
                                    session_id: ctx.session_id,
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
                                    .with_v6_linklocal(handle.ipv6cp_client_linklocal)
                                    .with_mtu(Some(handle.mtu)),
                                    None,
                                );
                            }
                            session_handle = Some(handle);
                            if !status_rx.is_running() {
                                status_rx.just_change_status(ServiceStatus::Running);
                            }

                            tracing::info!(
                                iface = %config.iface_name, sid = ctx.session_id,
                                client_ip = %nego_result.client_ip, server_ip = %nego_result.server_ip,
                                "PPPoE session online"
                            );
                        }
                    }
                };
                if !ppp.is_open() {
                    teardown_half_open_session(&config, &link, &err, &mut tx).await;
                } else if matches!(err, PppoeError::ServiceStopped) {
                    driver.hangup().await;
                } else if session_handle.is_some() {
                    if should_send_padt(&err) {
                        let _ =
                            send_padt(&ctx.server_mac, config.iface_mac, ctx.session_id, &mut tx)
                                .await;
                    }
                } else {
                    teardown_negotiating_session(&config, &ctx, &err, &mut tx).await;
                }
                err
            }
        };
        let was_online = session_handle.is_some();
        shutdown_session(&mut session_handle, session.as_ref()).await;
        if matches!(err, PppoeError::ServiceStopped) {
            status_rx.just_change_status(ServiceStatus::Stop);
            break;
        }
        if err.is_fatal() {
            tracing::error!(iface = %config.iface_name, error = %err, "PPPoE session failed");
            status_rx.just_change_status(ServiceStatus::Failed);
            break;
        }
        tracing::warn!(iface = %config.iface_name, error = %err, "PPPoE session lost, retrying");
        immediate_redial = redial_immediately_after(&err)
            || (was_online && matches!(err, PppoeError::ChannelClosed));
        retry_count += 1;
    }
    swap_if_changed(&session_runtime, SessionRuntime::Stopped);
}

/// Send LCP Terminate-Request (RFC 1661 §5.5) before PADT. RFC 2516 §5.5
/// prohibits further PPP traffic once either side sends PADT.
async fn send_terminate_and_padt(
    config: &PPPoEClientConfig,
    ctx: &SessionCtx,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    let term = PointToPoint::get_termination_request(0).convert_to_payload();
    let _ =
        send_pppoe_session_frame(&ctx.server_mac, config.iface_mac, ctx.session_id, term, tx).await;
    let _ = send_padt(&ctx.server_mac, config.iface_mac, ctx.session_id, tx).await;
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
    ctx: &SessionCtx,
    err: &PppoeError,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    if should_send_terminate(err) {
        send_terminate_and_padt(config, ctx, tx).await;
    } else if should_send_padt(err) {
        // The peer closed LCP itself (Terminate-Ack was already sent by the
        // negotiation phase); only the PPPoE session still needs freeing.
        let _ = send_padt(&ctx.server_mac, config.iface_mac, ctx.session_id, tx).await;
    }
}

/// A peer Terminate-Request has already been acknowledged (RFC 1661 §5.5).
/// After PADT, even PPP termination packets are forbidden (RFC 2516 §5.5).
fn should_send_terminate(e: &PppoeError) -> bool {
    !matches!(e, PppoeError::PadtReceived | PppoeError::PeerTerminated)
}

/// PADT signals that the PPPoE session has ended (RFC 2516 §5.5).
/// We send it even after LCP termination unless the peer already sent it.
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
