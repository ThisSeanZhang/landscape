use std::time::SystemTime;

use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, sleep};

use landscape_common::net_proto::ppp::{PPPOption, PointToPoint};
use landscape_common::net_proto::pppoe::PPPoEFrame;
use landscape_common::service::ServiceHandle;

use super::PPPoEClientConfig;
use super::error::PppoeError;
#[cfg(test)]
pub(crate) use super::link::discovery_tag_error;
pub(crate) use super::link::extract_l2;
use super::link::{PppoeLink, SessionCtx};
use super::rx::{PppoeRx, SessionEvent};
use super::{
    DEFAULT_TIMEOUT, ETH_P_PPOES, MAX_LCP_RETRIES, MAX_NAK_LOOPS, OPT_AUTH, PppoeResult,
    SessionPacket, parse_session_packet,
};

/// CHAP with MD5 (RFC 1994 §4.1): the only digest this client runs.
pub(crate) const CHAP_ALGORITHM_MD5: u8 = 0x05;
/// PAP (RFC 1334): Authentication-Protocol 0xc023.
pub(crate) const AUTH_PROTO_PAP: u16 = 0xc023;
/// CHAP (RFC 1994): Authentication-Protocol 0xc223.
pub(crate) const AUTH_PROTO_CHAP: u16 = 0xc223;

#[derive(Clone)]
pub(crate) struct LcpPhaseResult {
    pub session_id: u16,
    pub server_mac: Vec<u8>,
    pub mru: u16,
    pub magic_number: u32,
    pub auth_type: u16,
    /// CHAP algorithm byte from the peer's Authentication-Protocol option
    /// (`None` for PAP, or when the peer's option omitted it). Recorded so
    /// a mid-session LCP renegotiation can Nak with the established
    /// 5-byte CHAP form (RFC 1994 §4.1), like pppd does.
    pub auth_algorithm: Option<u8>,
    pub peer_mru: u16,
    pub peer_magic: u32,
}

struct LcpState {
    session_id: u16,
    server_mac: Vec<u8>,
    our_mru: u16,
    our_magic: u32,
    cfg_req_id: u8,
    our_config_acked: bool,
    peer_mru: u16,
    peer_magic: u32,
    auth_type: u16,
    auth_algorithm: Option<u8>,
    /// Consecutive unanswered auth Naks sent while answering the peer's
    /// LCP Config-Request (pppd `nakloops`): bounds a peer that keeps
    /// requesting an authentication we cannot run.
    auth_nak_loops: u8,
    peer_config_received: bool,
}

impl LcpState {
    fn new(config: &PPPoEClientConfig, ctx: &SessionCtx) -> Self {
        Self {
            session_id: ctx.session_id,
            server_mac: ctx.server_mac.clone(),
            our_mru: config.requested_mru,
            our_magic: 0,
            cfg_req_id: 0,
            our_config_acked: false,
            peer_mru: 0,
            peer_magic: 0,
            auth_type: 0,
            auth_algorithm: None,
            auth_nak_loops: 0,
            peer_config_received: false,
        }
    }
}

/// Test-only compatibility entry point: runs discovery + LCP over a single
/// merged frame channel (the pre-split client API).
#[cfg(test)]
pub(crate) async fn run(
    config: &PPPoEClientConfig,
    tx: &mut mpsc::Sender<Vec<u8>>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    status_rx: &ServiceHandle,
) -> PppoeResult<LcpPhaseResult> {
    let mut link = PppoeLink::new();
    let mut io = PppoeRx::merged(rx);
    let ctx = link.discover(config, &mut io, tx, status_rx).await?;
    run_lcp(config, &ctx, &mut io, &mut link, tx, status_rx).await
}

/// Frame I/O channels for an LCP phase: session receive path, link
/// state, and the raw frame transmit channel.
struct LcpIo<'a, 'rx> {
    rx: &'a mut PppoeRx<'rx>,
    link: &'a mut PppoeLink,
    tx: &'a mut mpsc::Sender<Vec<u8>>,
}

pub(crate) async fn run_lcp(
    config: &PPPoEClientConfig,
    ctx: &SessionCtx,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    tx: &mut mpsc::Sender<Vec<u8>>,
    status_rx: &ServiceHandle,
) -> PppoeResult<LcpPhaseResult> {
    let io = LcpIo { rx, link, tx };
    run_lcp_inner(config, ctx, None, None, io, status_rx).await
}

/// Re-enter the LCP phase within an established PPPoE session after the
/// peer restarted LCP mid-negotiation (some BRAS, e.g. Huawei, do this
/// after the first CHAP Response and expect a second LCP+auth round,
/// like pppd handles). `initial_raw` is the peer Configure-Request that
/// triggered the renegotiation; it is handled first so we do not have
/// to wait for the peer to retransmit it.
pub(crate) async fn run_lcp_renegotiation(
    config: &PPPoEClientConfig,
    previous: &LcpPhaseResult,
    initial_raw: Vec<u8>,
    rx: &mut PppoeRx<'_>,
    link: &mut PppoeLink,
    tx: &mut mpsc::Sender<Vec<u8>>,
    status_rx: &ServiceHandle,
) -> PppoeResult<LcpPhaseResult> {
    let ctx = SessionCtx {
        session_id: previous.session_id,
        server_mac: previous.server_mac.clone(),
    };
    let io = LcpIo { rx, link, tx };
    run_lcp_inner(config, &ctx, Some(previous), Some(initial_raw), io, status_rx).await
}

async fn run_lcp_inner(
    config: &PPPoEClientConfig,
    ctx: &SessionCtx,
    previous: Option<&LcpPhaseResult>,
    initial_raw: Option<Vec<u8>>,
    io: LcpIo<'_, '_>,
    status_rx: &ServiceHandle,
) -> PppoeResult<LcpPhaseResult> {
    let LcpIo { rx, link, tx } = io;
    let magic_number = previous.map(|prev| prev.magic_number).unwrap_or_else(|| {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as u32
    });

    let mut state = LcpState::new(config, ctx);
    if let Some(prev) = previous {
        state.our_mru = prev.mru;
        state.our_magic = prev.magic_number;
    }
    let mut lcp_retries: u8 = 0;
    let stop_token = status_rx.stop_token();

    let timeout_sleep = sleep(Duration::from_secs(0));
    tokio::pin!(timeout_sleep);
    timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));

    if let Some(raw) = initial_raw
        && let Some(result) = handle_lcp_packet(&raw, &mut state, config, magic_number, tx).await?
    {
        return Ok(result);
    }

    loop {
        tokio::select! {
            _ = stop_token.cancelled() => {
                return Err(PppoeError::ServiceStopped);
            }
            event = rx.next_event(link) => {
                match event {
                    None => return Err(PppoeError::ChannelClosed),
                    Some(SessionEvent::LinkDown) => return Err(PppoeError::PadtReceived),
                    Some(SessionEvent::Frame(raw)) => {
                        // Defensive: a buggy AC could put a PADT on 0x8864.
                        if matches!(
                            parse_session_packet(&raw, state.session_id, &state.server_mac),
                            Some(SessionPacket::Padt)
                        ) {
                            return Err(PppoeError::PadtReceived);
                        }
                        if let Some(result) =
                            handle_lcp_packet(&raw, &mut state, config, magic_number, tx).await?
                        {
                            return Ok(result);
                        }
                    }
                }
            }
            _ = &mut timeout_sleep => {
                lcp_retries += 1;
                if lcp_retries > MAX_LCP_RETRIES {
                    return Err(PppoeError::LcpTimeout);
                }
                if !state.our_config_acked {
                    state.cfg_req_id = state.cfg_req_id.wrapping_add(1);
                    send_lcp_config_request(
                        config,
                        state.session_id,
                        state.cfg_req_id,
                        state.our_mru,
                        state.our_magic,
                        &state.server_mac,
                        tx,
                    )
                    .await?;
                }
                timeout_sleep.as_mut().reset(
                    Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT * (lcp_retries as u64 + 1)),
                );
            }
        }
    }
}

async fn handle_lcp_packet(
    raw: &[u8],
    state: &mut LcpState,
    config: &PPPoEClientConfig,
    generated_magic: u32,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> PppoeResult<Option<LcpPhaseResult>> {
    let Some((src_mac, eth_payload)) = extract_l2(raw) else {
        return Ok(None);
    };
    if src_mac != state.server_mac.as_slice() {
        return Ok(None);
    }
    if eth_payload.len() < 4 || u16::from_be_bytes([eth_payload[0], eth_payload[1]]) != ETH_P_PPOES
    {
        return Ok(None);
    }
    let Some(mut frame) = PPPoEFrame::new(&eth_payload[2..]) else {
        return Ok(None);
    };
    if frame.sid != state.session_id {
        return Ok(None);
    }
    let Some(lcp) = PointToPoint::new(&frame.payload) else {
        return Ok(None);
    };
    if !lcp.is_lcp_config() {
        return Ok(None);
    }

    if lcp.is_request() {
        let (mru, magic, at, alg, _count) = parse_lcp_request_options(&lcp.payload);
        let (Some(mru), Some(magic), Some(at)) = (mru, magic, at) else {
            tracing::warn!(iface = %config.iface_name, "peer LCP Config-Request missing required options");
            return Err(PppoeError::LcpConfigRejected);
        };

        // pppd semantics (lcp.c:1618-1663): an authentication we cannot run
        // (CHAP with anything but MD5, or an unknown protocol such as EAP)
        // is answered with a Configure-Nak suggesting CHAP/MD5 in its
        // 5-byte form, so the peer can retry with a workable auth instead
        // of failing the CHAP exchange opaquely later.
        let auth_supported =
            at == AUTH_PROTO_PAP || (at == AUTH_PROTO_CHAP && alg == Some(CHAP_ALGORITHM_MD5));
        if !auth_supported {
            if state.auth_nak_loops >= MAX_NAK_LOOPS {
                tracing::error!(
                    iface = %config.iface_name,
                    auth_type = format!("0x{at:04x}"),
                    "peer keeps requesting an unsupported authentication"
                );
                return Err(PppoeError::LcpConfigRejected);
            }
            state.auth_nak_loops += 1;
            let nak = lcp.gen_nak(
                [
                    OPT_AUTH,
                    5,
                    (AUTH_PROTO_CHAP >> 8) as u8,
                    AUTH_PROTO_CHAP as u8,
                    CHAP_ALGORITHM_MD5,
                ]
                .to_vec(),
            );
            super::send_pppoe_session_frame(
                &state.server_mac,
                config.iface_mac,
                state.session_id,
                nak,
                tx,
            )
            .await?;
            tracing::warn!(
                iface = %config.iface_name,
                auth_type = format!("0x{at:04x}"),
                algorithm = ?alg,
                "peer requested an unsupported authentication, suggesting CHAP/MD5"
            );
            return Ok(None);
        }
        state.auth_nak_loops = 0;

        state.peer_config_received = true;
        state.auth_type = at;
        state.auth_algorithm = alg;
        state.peer_mru = mru;
        state.peer_magic = magic;

        frame.payload = lcp.gen_ack();
        super::send_pppoe_session_frame(
            &state.server_mac,
            config.iface_mac,
            state.session_id,
            frame.payload.clone(),
            tx,
        )
        .await?;

        tracing::info!(
            iface = %config.iface_name,
            mru, magic,
            auth_type = format!("0x{at:04x}"),
            "acknowledged peer LCP Config-Request"
        );

        if !state.our_config_acked {
            state.our_magic = generated_magic;
            state.cfg_req_id = state.cfg_req_id.wrapping_add(1);
            send_lcp_config_request(
                config,
                state.session_id,
                state.cfg_req_id,
                state.our_mru,
                state.our_magic,
                &state.server_mac,
                tx,
            )
            .await?;
        }
    } else if lcp.is_ack() {
        let (mru, magic) = parse_lcp_mru_magic_options(&lcp.payload);
        if let (Some(mru), Some(magic)) = (mru, magic) {
            state.our_config_acked = true;
            tracing::info!(
                iface = %config.iface_name,
                mru, magic,
                "our LCP config acknowledged by peer"
            );
        }
    } else if lcp.is_nak() {
        let (mru, magic) = parse_lcp_mru_magic_options(&lcp.payload);
        if let (Some(mru), Some(magic)) = (mru, magic) {
            state.our_config_acked = false;
            state.cfg_req_id = state.cfg_req_id.wrapping_add(1);
            state.our_magic = magic;
            state.our_mru = mru.min(state.our_mru);
            send_lcp_config_request(
                config,
                state.session_id,
                state.cfg_req_id,
                state.our_mru,
                state.our_magic,
                &state.server_mac,
                tx,
            )
            .await?;
            tracing::warn!(
                iface = %config.iface_name,
                suggested_mru = mru,
                suggested_magic = magic,
                "peer NAK'd our LCP config, resending with suggested values"
            );
        }
    } else if lcp.is_reject() {
        tracing::error!(iface = %config.iface_name, "peer rejected our LCP configuration");
        return Err(PppoeError::LcpConfigRejected);
    } else if lcp.is_termination() {
        tracing::warn!(
            iface = %config.iface_name,
            "peer sent LCP termination request during LCP negotiation"
        );
        let ack = lcp.get_termination_ack();
        super::send_pppoe_session_frame(
            &state.server_mac,
            config.iface_mac,
            state.session_id,
            ack,
            tx,
        )
        .await?;
        return Err(PppoeError::PeerTerminated);
    }

    if state.our_config_acked && state.peer_config_received {
        return Ok(Some(LcpPhaseResult {
            session_id: state.session_id,
            server_mac: state.server_mac.clone(),
            mru: state.our_mru,
            magic_number: state.our_magic,
            auth_type: state.auth_type,
            auth_algorithm: state.auth_algorithm,
            peer_mru: state.peer_mru,
            peer_magic: state.peer_magic,
        }));
    }

    Ok(None)
}

pub(crate) fn parse_lcp_request_options(
    payload: &[u8],
) -> (Option<u16>, Option<u32>, Option<u16>, Option<u8>, usize) {
    let mut mru = None;
    let mut magic_number = None;
    let mut auth_type = None;
    let mut auth_algorithm = None;
    let mut count = 0;
    for op in PPPOption::from_bytes(payload) {
        count += 1;
        if op.is_mru() && op.data.len() >= 2 {
            mru = Some(u16::from_be_bytes([op.data[0], op.data[1]]));
        } else if op.is_magic_number() && op.data.len() >= 4 {
            magic_number =
                Some(u32::from_be_bytes([op.data[0], op.data[1], op.data[2], op.data[3]]));
        } else if op.is_auth_type() && op.data.len() >= 2 {
            let proto = u16::from_be_bytes([op.data[0], op.data[1]]);
            auth_type = Some(proto);
            // Only CHAP carries an algorithm byte after the protocol
            // (RFC 1994 §4.1); PAP's option ends at the protocol.
            if proto == 0xc223 && op.data.len() >= 3 {
                auth_algorithm = Some(op.data[2]);
            }
        }
    }
    (mru, magic_number, auth_type, auth_algorithm, count)
}

pub(crate) fn parse_lcp_mru_magic_options(payload: &[u8]) -> (Option<u16>, Option<u32>) {
    let mut mru = None;
    let mut magic_number = None;
    for op in PPPOption::from_bytes(payload) {
        if op.is_mru() && op.data.len() >= 2 {
            mru = Some(u16::from_be_bytes([op.data[0], op.data[1]]));
        } else if op.is_magic_number() && op.data.len() >= 4 {
            magic_number =
                Some(u32::from_be_bytes([op.data[0], op.data[1], op.data[2], op.data[3]]));
        }
    }
    (mru, magic_number)
}

async fn send_lcp_config_request(
    config: &PPPoEClientConfig,
    session_id: u16,
    req_id: u8,
    mru: u16,
    magic: u32,
    server_mac: &[u8],
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> PppoeResult<()> {
    let l2 = super::build_l2_header(server_mac, config.iface_mac, ETH_P_PPOES);
    let frame = PPPoEFrame::get_ppp_mru_config_request(session_id, req_id, mru, magic);
    let packet: Vec<u8> = [l2.to_vec(), frame.convert_to_payload()].concat();
    tx.send(packet).await.map_err(|_| PppoeError::ChannelClosed)?;
    Ok(())
}
