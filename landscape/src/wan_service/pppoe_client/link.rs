use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, sleep};

use landscape_common::net::MacAddr;
use landscape_common::net_proto::pppoe::{PPPoEFrame, PPPoETag};
use landscape_common::service::ServiceHandle;

use super::rx::PppoeRx;
use super::{
    DEFAULT_TIMEOUT, ETH_P_PPOED, MAX_DISCOVERY_RETRIES, PPPoEClientConfig, PppoeError,
    PppoeResult, SessionPacket, parse_session_packet,
};

/// The session confirmed by PADS.
#[derive(Clone)]
pub(crate) struct SessionCtx {
    pub session_id: u16,
    pub server_mac: Vec<u8>,
}

#[derive(PartialEq, Eq)]
pub(crate) enum LinkEvent {
    Continue,
    LinkDown,
}

/// Discovery side of the PPPoE link. It stays alive for the whole service
/// lifetime: during the session phase it keeps handling `0x8863` frames (PADT)
/// while the PPP session state machine drives `0x8864`.
pub(crate) struct PppoeLink {
    session: Option<SessionCtx>,
}

struct RequestSession {
    server_mac: Vec<u8>,
    ac_cookie: Option<Vec<u8>>,
}

enum DiscoveryState {
    Discovering,
    RequestSession { req: RequestSession },
}

impl PppoeLink {
    pub(crate) fn new() -> Self {
        Self { session: None }
    }

    pub(crate) fn session(&self) -> Option<&SessionCtx> {
        self.session.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn for_session(ctx: &SessionCtx) -> Self {
        Self { session: Some(ctx.clone()) }
    }

    pub(crate) async fn discover(
        &mut self,
        config: &PPPoEClientConfig,
        rx: &mut PppoeRx<'_>,
        tx: &mut mpsc::Sender<Vec<u8>>,
        status_rx: &ServiceHandle,
    ) -> PppoeResult<SessionCtx> {
        // Control packets are fanned out to every client on the same VLAN.
        // Keep the chain in the high half and vary the low half on redial.
        let host_uniq =
            (u32::from(config.chain_id) << 16) | u32::from(rand::random::<u16>().max(1));
        let mut state = DiscoveryState::Discovering;
        let mut retries: u8 = 0;
        let stop_token = status_rx.stop_token();

        send_padi(config, host_uniq, tx).await?;

        let timeout_sleep = sleep(Duration::from_secs(0));
        tokio::pin!(timeout_sleep);
        timeout_sleep.as_mut().reset(Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT));

        loop {
            tokio::select! {
                _ = stop_token.cancelled() => {
                    return Err(PppoeError::ServiceStopped);
                }
                raw = rx.next_disc() => {
                    let Some(raw) = raw else {
                        return Err(PppoeError::ChannelClosed);
                    };

                    match &mut state {
                        DiscoveryState::Discovering => {
                            if let Some(req) = handle_discovery(&raw, config, host_uniq)? {
                                send_padr(
                                    config,
                                    host_uniq,
                                    &req.server_mac,
                                    req.ac_cookie.clone(),
                                    tx,
                                )
                                .await?;
                                state = DiscoveryState::RequestSession { req };
                                retries = 0;
                                timeout_sleep.as_mut().reset(
                                    Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT),
                                );
                            }
                        }
                        DiscoveryState::RequestSession { req } => {
                            if let Some(session_id) =
                                handle_session_confirm(&raw, config, host_uniq, &req.server_mac)?
                            {
                                let ctx = SessionCtx {
                                    session_id,
                                    server_mac: req.server_mac.clone(),
                                };
                                self.session = Some(ctx.clone());
                                return Ok(ctx);
                            }
                        }
                    }
                }
                _ = &mut timeout_sleep => {
                    let req = match &mut state {
                        DiscoveryState::Discovering => {
                            retries += 1;
                            if retries > MAX_DISCOVERY_RETRIES {
                                return Err(PppoeError::DiscoveryTimeout);
                            }
                            send_padi(config, host_uniq, tx).await?;
                            None
                        }
                        DiscoveryState::RequestSession { req } => {
                            retries += 1;
                            if retries > MAX_DISCOVERY_RETRIES {
                                return Err(PppoeError::DiscoveryTimeout);
                            }
                            Some(req)
                        }
                    };

                    if let Some(req) = req {
                        send_padr(config, host_uniq, &req.server_mac, req.ac_cookie.clone(), tx)
                            .await?;
                    }
                    timeout_sleep.as_mut().reset(
                        Instant::now() + Duration::from_secs(DEFAULT_TIMEOUT),
                    );
                }
            }
        }
    }

    /// Handle a discovery-phase frame during the session phase. Only a PADT for
    /// the current session matters; stray PADO/PADS are ignored.
    pub(crate) fn on_disc(&mut self, raw: &[u8]) -> LinkEvent {
        if let Some(ctx) = &self.session
            && matches!(
                parse_session_packet(raw, ctx.session_id, &ctx.server_mac),
                Some(SessionPacket::Padt)
            )
        {
            return LinkEvent::LinkDown;
        }
        LinkEvent::Continue
    }
}

pub(crate) fn extract_l2(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 14 {
        return None;
    }
    Some((&data[6..12], &data[12..]))
}

/// RFC 2516 §5.4: a PADO/PADS carrying one of the error tags means the AC
/// refuses to serve the request (Service-Name mismatch, no resources, ...).
pub(crate) fn discovery_tag_error(tag: &PPPoETag) -> Option<String> {
    let (name, msg): (&str, &Vec<u8>) = match tag {
        PPPoETag::ServiceNameError(msg) => ("Service-Name-Error", msg),
        PPPoETag::ACSystemError(msg) => ("AC-System-Error", msg),
        PPPoETag::GenericError(msg) => ("Generic-Error", msg),
        _ => return None,
    };
    Some(if msg.is_empty() {
        name.to_string()
    } else {
        format!("{name}: {}", String::from_utf8_lossy(msg))
    })
}

fn handle_discovery(
    raw: &[u8],
    config: &PPPoEClientConfig,
    host_uniq: u32,
) -> PppoeResult<Option<RequestSession>> {
    let Some((src_mac, eth_payload)) = extract_l2(raw) else {
        return Ok(None);
    };
    if eth_payload.len() < 4 || u16::from_be_bytes([eth_payload[0], eth_payload[1]]) != ETH_P_PPOED
    {
        return Ok(None);
    }
    let Some(frame) = PPPoEFrame::new(&eth_payload[2..]) else {
        return Ok(None);
    };
    if !frame.is_offer() {
        return Ok(None);
    }

    let mut ac_cookie = None;
    let mut ac_name = None;
    let mut matched = false;
    let mut error_tag = None;
    for tag in PPPoETag::from_bytes(&frame.payload) {
        if error_tag.is_none() {
            error_tag = discovery_tag_error(&tag);
        }
        match tag {
            PPPoETag::HostUniq(id) => matched = id == host_uniq,
            PPPoETag::AcCookie(cookie) => ac_cookie = Some(cookie),
            PPPoETag::AcName(name) => ac_name = Some(name),
            _ => {}
        }
    }

    if !matched {
        tracing::debug!(iface = %config.iface_name, chain = config.chain_id, "ignoring PADO for another discovery");
        return Ok(None);
    }

    if let Some(reason) = error_tag {
        tracing::warn!(
            iface = %config.iface_name,
            %reason,
            "PADO carries an error tag, the AC refuses to serve this request"
        );
        return Err(PppoeError::DiscoveryRejected(reason));
    }

    if let Some(ref allowed) = config.ac_name
        && !allowed.is_empty()
    {
        let received = ac_name.as_ref().map(|n| String::from_utf8_lossy(n).into_owned());
        if received.as_deref() != Some(allowed.as_str()) {
            tracing::info!(
                iface = %config.iface_name,
                expected_ac = %allowed,
                ?received,
                "ignoring PADO from non-matching AC"
            );
            return Ok(None);
        }
    }

    tracing::info!(iface = %config.iface_name, "received matching PADO");
    Ok(Some(RequestSession { server_mac: src_mac.to_vec(), ac_cookie }))
}

fn handle_session_confirm(
    raw: &[u8],
    config: &PPPoEClientConfig,
    host_uniq: u32,
    server_mac: &[u8],
) -> PppoeResult<Option<u16>> {
    let Some((src_mac, eth_payload)) = extract_l2(raw) else {
        return Ok(None);
    };
    if eth_payload.len() < 4 || u16::from_be_bytes([eth_payload[0], eth_payload[1]]) != ETH_P_PPOED
    {
        return Ok(None);
    }
    let Some(frame) = PPPoEFrame::new(&eth_payload[2..]) else {
        return Ok(None);
    };
    if !frame.is_confirm() {
        return Ok(None);
    }
    if src_mac != server_mac {
        return Ok(None);
    }

    let mut matched = false;
    let mut error_tag = None;
    for tag in PPPoETag::from_bytes(&frame.payload) {
        if error_tag.is_none() {
            error_tag = discovery_tag_error(&tag);
        }
        if let PPPoETag::HostUniq(id) = tag {
            matched = id == host_uniq;
        }
    }

    if !matched {
        tracing::debug!(iface = %config.iface_name, chain = config.chain_id, "ignoring PADS for another discovery");
        return Ok(None);
    }

    if let Some(reason) = error_tag {
        tracing::warn!(
            iface = %config.iface_name,
            %reason,
            "PADS carries an error tag, the AC denied the session"
        );
        return Err(PppoeError::DiscoveryRejected(reason));
    }

    if frame.sid == 0 || frame.sid == 0xffff {
        tracing::error!(
            iface = %config.iface_name,
            session_id = frame.sid,
            "access concentrator used a forbidden session id (RFC 2516)"
        );
    }

    tracing::info!(
        iface = %config.iface_name,
        session_id = frame.sid,
        "received matching PADS, session established"
    );

    Ok(Some(frame.sid))
}

async fn send_padi(
    config: &PPPoEClientConfig,
    host_uniq: u32,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> PppoeResult<()> {
    tracing::info!(iface = %config.iface_name, host_uniq, "sending PADI");
    let l2 = super::build_l2_header(&MacAddr::broadcast().octets(), config.iface_mac, ETH_P_PPOED);
    let frame = PPPoEFrame::get_discover_with_host_uniq(host_uniq);
    let packet: Vec<u8> = [l2.to_vec(), frame.convert_to_payload()].concat();
    tx.send(packet).await.map_err(|_| PppoeError::ChannelClosed)?;
    Ok(())
}

async fn send_padr(
    config: &PPPoEClientConfig,
    host_uniq: u32,
    server_mac: &[u8],
    ac_cookie: Option<Vec<u8>>,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> PppoeResult<()> {
    tracing::info!(iface = %config.iface_name, host_uniq, "sending PADR");
    let l2 = super::build_l2_header(server_mac, config.iface_mac, ETH_P_PPOED);
    let frame = PPPoEFrame::get_request(host_uniq, ac_cookie);
    let packet: Vec<u8> = [l2.to_vec(), frame.convert_to_payload()].concat();
    tx.send(packet).await.map_err(|_| PppoeError::ChannelClosed)?;
    Ok(())
}
