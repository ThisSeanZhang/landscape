use std::net::Ipv4Addr;

use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, sleep};

use landscape_common::net::MacAddr;
use landscape_common::net_proto::ppp::{PPPOption, PointToPoint};
use landscape_common::service::ServiceHandle;

use super::PPPoEClientConfig;
use super::auth::{Authenticator, ChapAuthenticator, PapAuthenticator};
use super::link::PppoeLink;
#[cfg(test)]
use super::link::SessionCtx;
use super::rx::{PppoeRx, SessionEvent};

use super::error::PppoeError;
use super::lcp::{LcpPhaseResult, run_lcp_renegotiation};
use super::{
    DEFAULT_TIMEOUT, LCP_ECHO_INTERVAL, MAX_ECHO_FAILURES, PppoeResult, SessionPacket,
    echo_reply_is_valid_liveness,
};

#[derive(Debug)]
pub(crate) struct NegotiationResult {
    pub client_ip: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub ipv6cp_client_id: Option<Vec<u8>>,
    pub ipv6cp_server_id: Option<Vec<u8>>,
    pub echo_req_id: u8,
}

pub(crate) const MAX_AUTH_RETRIES: u8 = 3;
pub(crate) const MAX_NCP_RETRIES: u8 = 5;

struct IpcpState {
    req_id: u8,
    requesting_ip: Ipv4Addr,
    our_ip: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
    retries: u8,
}

impl IpcpState {
    fn new() -> Self {
        Self {
            req_id: 0,
            requesting_ip: Ipv4Addr::UNSPECIFIED,
            our_ip: None,
            peer_ip: None,
            retries: 0,
        }
    }

    fn done(&self) -> bool {
        self.our_ip.is_some() && self.peer_ip.is_some()
    }
}

struct Ipv6cpState {
    req_id: u8,
    our_id: Vec<u8>,
    our_confirmed_id: Option<Vec<u8>>,
    peer_id: Option<Vec<u8>>,
    rejected: bool,
    retries: u8,
}

impl Ipv6cpState {
    fn new(mac: MacAddr) -> Self {
        let octets = mac.octets();
        let id = vec![octets[0], octets[1], octets[2], 0xff, 0xfe, octets[3], octets[4], octets[5]];
        Self {
            req_id: 0,
            our_id: id,
            our_confirmed_id: None,
            peer_id: None,
            rejected: false,
            retries: 0,
        }
    }

    fn done(&self) -> bool {
        self.rejected || (self.our_confirmed_id.is_some() && self.peer_id.is_some())
    }
}

/// Test compatibility entry point: negotiation over a single merged frame
/// channel (the pre-split client API).
#[cfg(test)]
pub(crate) async fn run(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    tx: &mut mpsc::Sender<Vec<u8>>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    status_rx: &ServiceHandle,
) -> PppoeResult<NegotiationResult> {
    let ctx = SessionCtx {
        session_id: lcp.session_id,
        server_mac: lcp.server_mac.clone(),
    };
    let mut link = PppoeLink::for_session(&ctx);
    let mut io = PppoeRx::merged(rx);
    run_with_io(config, lcp, tx, &mut io, &mut link, status_rx).await
}

enum AttemptOutcome {
    Done(NegotiationResult),
    /// Peer restarted LCP mid-negotiation; carries the raw
    /// Configure-Request frame that triggered it.
    Renegotiate(Vec<u8>),
}

pub(crate) async fn run_with_io(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    tx: &mut mpsc::Sender<Vec<u8>>,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    status_rx: &ServiceHandle,
) -> PppoeResult<NegotiationResult> {
    // Some BRAS (e.g. Huawei) restart LCP after the first CHAP Response
    // instead of returning CHAP Success, expecting a second LCP+auth
    // round within the same PPPoE session (pppd completes this fine).
    // Re-enter the LCP phase, then restart authentication and NCP from
    // scratch with the renegotiated parameters.
    let mut current = lcp.clone();
    loop {
        match run_attempt(config, &current, tx, rx, link, status_rx).await? {
            AttemptOutcome::Done(result) => return Ok(result),
            AttemptOutcome::Renegotiate(initial_raw) => {
                tracing::info!(
                    iface = %config.iface_name,
                    "peer restarted LCP during negotiation, renegotiating"
                );
                current =
                    run_lcp_renegotiation(config, &current, initial_raw, rx, link, tx, status_rx)
                        .await?;
            }
        }
    }
}

async fn run_attempt(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    tx: &mut mpsc::Sender<Vec<u8>>,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    status_rx: &ServiceHandle,
) -> PppoeResult<AttemptOutcome> {
    let mut auth: Option<Box<dyn Authenticator>> = match lcp.auth_type {
        0xc023 => Some(Box::new(PapAuthenticator::new(&config.peer_id, &config.password))),
        0xc223 => Some(Box::new(ChapAuthenticator::new(&config.peer_id, &config.password))),
        _ => return Err(PppoeError::UnsupportedAuthType(lcp.auth_type)),
    };
    let auth_is_pap = lcp.auth_type == 0xc023;

    let mut auth_done = false;
    let mut auth_retries: u8 = 0;

    let mut ipcp = IpcpState::new();
    let mut ipv6cp = Ipv6cpState::new(config.iface_mac);

    let mut echo_req_id: u8 = 0;
    let mut echo_failures: u8 = 0;

    if auth_is_pap && let Some(payload) = auth.as_ref().unwrap().outgoing_packet() {
        super::send_pppoe_session_frame(
            &lcp.server_mac,
            config.iface_mac,
            lcp.session_id,
            payload,
            tx,
        )
        .await?;
    }

    send_echo_request(config, lcp, echo_req_id, lcp.magic_number, tx).await?;
    echo_failures += 1;
    echo_req_id = echo_req_id.wrapping_add(1);

    let timeout_sleep = sleep(Duration::from_secs(0));
    tokio::pin!(timeout_sleep);
    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));

    let echo_interval = config.lcp_echo_interval.unwrap_or(LCP_ECHO_INTERVAL);
    let echo_sleep = sleep(Duration::from_secs(0));
    tokio::pin!(echo_sleep);
    echo_sleep.as_mut().reset(Instant::now() + Duration::from_secs(echo_interval));

    let stop_token = status_rx.stop_token();

    loop {
        tokio::select! {
            _ = stop_token.cancelled() => {
                return Err(PppoeError::ServiceStopped);
            }
            event = rx.next_event(link) => {
                let raw = match event {
                    None => return Err(PppoeError::ChannelClosed),
                    Some(SessionEvent::LinkDown) => return Err(PppoeError::PadtReceived),
                    Some(SessionEvent::Frame(raw)) => raw,
                };

                let ppp = match super::parse_session_packet(&raw, lcp.session_id, &lcp.server_mac) {
                    Some(SessionPacket::Ppp(ppp)) => ppp,
                    Some(SessionPacket::Padt) => {
                        tracing::warn!(
                            iface = %config.iface_name,
                            "received PADT during negotiation, session terminated by peer"
                        );
                        return Err(PppoeError::PadtReceived);
                    }
                    None => { continue; }
                };

                if ppp.is_pap_auth() || ppp.is_chap() {
                    if let Some(mut authenticator) = auth.take() {
                        let result = authenticator.handle_incoming(&ppp);
                        if let Some(response) = result.response {
                            super::send_pppoe_session_frame(
                                &lcp.server_mac, config.iface_mac, lcp.session_id, response, tx,
                            ).await?;
                        }
                        if result.failed {
                            return Err(PppoeError::AuthFailed(
                                format!("{:?}", authenticator)
                            ));
                        }
                        if result.done {
                            tracing::info!(iface = %config.iface_name, "authentication succeeded");
                            auth_done = true;
                            auth = None;

                            send_ipcp_request(config, lcp, &mut ipcp, tx).await?;
                            send_ipv6cp_request(config, lcp, &mut ipv6cp, tx).await?;
                        } else {
                            auth = Some(authenticator);
                        }
                    }
                    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));
                } else if ppp.is_ipcp() {
                    handle_ipcp_packet(config, lcp, &mut ipcp, &ppp, tx).await?;
                    if ipcp.done() && ipv6cp.done() {
                        return Ok(AttemptOutcome::Done(build_result(&ipcp, &ipv6cp, echo_req_id)));
                    }
                    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));
                } else if ppp.is_ipv6cp() {
                    handle_ipv6cp_packet(config, lcp, &mut ipv6cp, &ppp, tx).await?;
                    if ipcp.done() && ipv6cp.done() {
                        return Ok(AttemptOutcome::Done(build_result(&ipcp, &ipv6cp, echo_req_id)));
                    }
                    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));
                } else if ppp.is_lcp_config() {
                    if ppp.is_request() {
                        // Peer restarted LCP: hand the frame to the
                        // outer loop, which re-enters the LCP phase
                        // and then restarts auth/NCP.
                        return Ok(AttemptOutcome::Renegotiate(raw));
                    } else if ppp.is_echo_request() {
                        // One-way liveness evidence only: does not reset the
                        // echo failure count (pppd semantics).
                        send_echo_reply(config, lcp, &ppp, tx).await?;
                    } else if ppp.is_echo_reply() {
                        if echo_reply_is_valid_liveness(&ppp, lcp.magic_number) {
                            echo_failures = 0;
                        }
                    } else if ppp.is_termination() {
                        let ack = ppp.get_termination_ack();
                        super::send_pppoe_session_frame(
                            &lcp.server_mac, config.iface_mac, lcp.session_id, ack, tx,
                        ).await?;
                        return Err(PppoeError::PeerTerminated);
                    } else if ppp.is_termination_ack() {
                        return Err(PppoeError::PeerTerminated);
                    } else if ppp.is_proto_reject()
                        && ppp.payload.len() >= 2 {
                            let proto = u16::from_be_bytes([ppp.payload[0], ppp.payload[1]]);
                            if proto == 0x8021 {
                                return Err(PppoeError::IpRequiredButRejected);
                            } else if proto == 0x8057 {
                                ipv6cp.rejected = true;
                                tracing::warn!(iface = %config.iface_name, "peer rejected IPv6CP");
                                if ipcp.done() && ipv6cp.done() {
                                    return Ok(AttemptOutcome::Done(build_result(&ipcp, &ipv6cp, echo_req_id)));
                                }
                            } else if proto == 0xc023 {
                                return Err(PppoeError::AuthFailed(
                                    "peer rejected PAP via protocol-reject".into(),
                                ));
                            }
                        }
                    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));
                }
            }
            _ = &mut timeout_sleep => {
                if !auth_done {
                    auth_retries += 1;
                    if auth_retries > MAX_AUTH_RETRIES {
                        return Err(PppoeError::AuthFailed("auth timeout".into()));
                    }
                    if auth_is_pap
                        && let Some(authenticator) = auth.as_ref()
                            && let Some(payload) = authenticator.outgoing_packet() {
                                super::send_pppoe_session_frame(
                                    &lcp.server_mac, config.iface_mac, lcp.session_id, payload, tx,
                                ).await?;
                            }
                    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));
                } else {
                    if !ipcp.done() {
                        ipcp.retries += 1;
                        if ipcp.retries > MAX_NCP_RETRIES {
                            return Err(PppoeError::LcpTimeout);
                        }
                        send_ipcp_request(config, lcp, &mut ipcp, tx).await?;
                    }
                    if !ipv6cp.done() {
                        ipv6cp.retries += 1;
                        if ipv6cp.retries > MAX_NCP_RETRIES {
                            ipv6cp.rejected = true;
                            tracing::warn!(iface = %config.iface_name, "IPv6CP timeout, marking as unavailable");
                            if ipcp.done() && ipv6cp.done() {
                                return Ok(AttemptOutcome::Done(build_result(&ipcp, &ipv6cp, echo_req_id)));
                            }
                        } else {
                            send_ipv6cp_request(config, lcp, &mut ipv6cp, tx).await?;
                        }
                    }
                    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));
                }
            }
            _ = &mut echo_sleep => {
                send_echo_request(config, lcp, echo_req_id, lcp.magic_number, tx).await?;
                echo_failures += 1;
                if echo_failures > MAX_ECHO_FAILURES {
                    return Err(PppoeError::EchoFailed(echo_failures));
                }
                // RFC 1661: every new Echo-Request must use a fresh id.
                echo_req_id = echo_req_id.wrapping_add(1);
                echo_sleep.as_mut().reset(Instant::now() + Duration::from_secs(echo_interval));
            }
        }
    }
}

fn build_result(ipcp: &IpcpState, ipv6cp: &Ipv6cpState, echo_req_id: u8) -> NegotiationResult {
    NegotiationResult {
        client_ip: ipcp.our_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        server_ip: ipcp.peer_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        ipv6cp_client_id: ipv6cp
            .our_confirmed_id
            .clone()
            .filter(|_| !ipv6cp.rejected && ipv6cp.peer_id.is_some()),
        ipv6cp_server_id: ipv6cp
            .peer_id
            .clone()
            .filter(|_| !ipv6cp.rejected && ipv6cp.our_confirmed_id.is_some()),
        echo_req_id,
    }
}

async fn handle_ipcp_packet(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    ipcp: &mut IpcpState,
    ppp: &PointToPoint,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    if ppp.is_ack() {
        for op in PPPOption::from_bytes(&ppp.payload) {
            if op.t == 3 && op.data.len() >= 4 {
                let addr = Ipv4Addr::new(op.data[0], op.data[1], op.data[2], op.data[3]);
                tracing::info!(iface = %config.iface_name, ip = %addr, "IPCP: our IPv4 address acknowledged");
                ipcp.our_ip = Some(addr);
            }
        }
    } else if ppp.is_nak() {
        ipcp.req_id = ipcp.req_id.wrapping_add(1);
        for op in PPPOption::from_bytes(&ppp.payload) {
            if op.t == 3 && op.data.len() >= 4 {
                let suggested = Ipv4Addr::new(op.data[0], op.data[1], op.data[2], op.data[3]);
                tracing::warn!(iface = %config.iface_name, ip = %suggested, "IPCP: peer suggested a different IPv4 address");
                ipcp.requesting_ip = suggested;
            }
        }
        send_ipcp_request_raw(config, lcp, ipcp.req_id, ipcp.requesting_ip, tx).await?;
    } else if ppp.is_request() {
        let mut reject_options = vec![];
        for op in PPPOption::from_bytes(&ppp.payload) {
            if op.t == 3 && op.data.len() >= 4 {
                let peer_ip = Ipv4Addr::new(op.data[0], op.data[1], op.data[2], op.data[3]);
                tracing::info!(iface = %config.iface_name, ip = %peer_ip, "IPCP: peer announced remote IPv4 address");
                ipcp.peer_ip = Some(peer_ip);
            } else {
                reject_options.extend(op.convert_to_payload());
            }
        }
        if !reject_options.is_empty() {
            let reject = ppp.gen_reject(reject_options);
            super::send_pppoe_session_frame(
                &lcp.server_mac,
                config.iface_mac,
                lcp.session_id,
                reject,
                tx,
            )
            .await?;
        } else if ipcp.peer_ip.is_some() {
            let ack = ppp.gen_ack();
            super::send_pppoe_session_frame(
                &lcp.server_mac,
                config.iface_mac,
                lcp.session_id,
                ack,
                tx,
            )
            .await?;
        }
    } else if ppp.is_reject() {
        tracing::error!(iface = %config.iface_name, "IPCP: our request was rejected");
        return Err(PppoeError::IpRequiredButRejected);
    }
    Ok(())
}

async fn handle_ipv6cp_packet(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    ipv6cp: &mut Ipv6cpState,
    ppp: &PointToPoint,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    if ppp.is_ack() {
        for op in PPPOption::from_bytes(&ppp.payload) {
            if op.t == 1 {
                ipv6cp.our_confirmed_id = Some(op.data.clone());
                tracing::info!(iface = %config.iface_name, "IPv6CP: our interface identifier acknowledged");
            }
        }
    } else if ppp.is_nak() {
        ipv6cp.req_id = ipv6cp.req_id.wrapping_add(1);
        for op in PPPOption::from_bytes(&ppp.payload) {
            if op.t == 1 {
                tracing::warn!(iface = %config.iface_name, "IPv6CP: peer suggested a different interface identifier");
                ipv6cp.our_id = op.data.clone();
            }
        }
        send_ipv6cp_request_raw(config, lcp, ipv6cp.req_id, &ipv6cp.our_id, tx).await?;
    } else if ppp.is_request() {
        let mut reject_options = vec![];
        for op in PPPOption::from_bytes(&ppp.payload) {
            if op.t == 1 {
                ipv6cp.peer_id = Some(op.data.clone());
                tracing::info!(iface = %config.iface_name, "IPv6CP: peer announced remote interface identifier");
            } else {
                reject_options.extend(op.convert_to_payload());
            }
        }
        if !reject_options.is_empty() {
            let reject = ppp.gen_reject(reject_options);
            super::send_pppoe_session_frame(
                &lcp.server_mac,
                config.iface_mac,
                lcp.session_id,
                reject,
                tx,
            )
            .await?;
        } else if ipv6cp.peer_id.is_some() {
            let ack = ppp.gen_ack();
            super::send_pppoe_session_frame(
                &lcp.server_mac,
                config.iface_mac,
                lcp.session_id,
                ack,
                tx,
            )
            .await?;
        }
    } else if ppp.is_reject() {
        ipv6cp.rejected = true;
        tracing::warn!(iface = %config.iface_name, "IPv6CP: our request was rejected");
    }
    Ok(())
}

async fn send_ipcp_request(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    ipcp: &mut IpcpState,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    ipcp.req_id = ipcp.req_id.wrapping_add(1);
    send_ipcp_request_raw(config, lcp, ipcp.req_id, ipcp.requesting_ip, tx).await
}

async fn send_ipcp_request_raw(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    req_id: u8,
    ip: Ipv4Addr,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    let payload = PointToPoint::get_ipcp_request_only_client_ip(req_id, ip).convert_to_payload();
    super::send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, payload, tx)
        .await?;
    Ok(())
}

async fn send_ipv6cp_request(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    ipv6cp: &mut Ipv6cpState,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    ipv6cp.req_id = ipv6cp.req_id.wrapping_add(1);
    send_ipv6cp_request_raw(config, lcp, ipv6cp.req_id, &ipv6cp.our_id, tx).await
}

async fn send_ipv6cp_request_raw(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    req_id: u8,
    iface_id: &[u8],
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    let payload = PointToPoint::get_ipv6cp_request(iface_id.to_vec(), req_id).convert_to_payload();
    super::send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, payload, tx)
        .await?;
    Ok(())
}

async fn send_echo_request(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    echo_id: u8,
    magic: u32,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    let payload = PointToPoint::gen_echo_request_with_magic(echo_id, magic);
    super::send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, payload, tx)
        .await
}

async fn send_echo_reply(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    ppp: &PointToPoint,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    let reply = ppp.gen_reply_with_magic(lcp.magic_number);
    super::send_pppoe_session_frame(&lcp.server_mac, config.iface_mac, lcp.session_id, reply, tx)
        .await
}
