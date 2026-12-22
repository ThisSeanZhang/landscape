use bytes::Buf;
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

const MAX_DISCOVERY_DELAY: Duration = Duration::from_secs(15);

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
    relay: Option<Vec<u8>>,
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
                                send_padr(config, host_uniq, &req, tx).await?;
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
                    if retries >= MAX_DISCOVERY_RETRIES {
                        return Err(PppoeError::DiscoveryTimeout);
                    }
                    retries += 1;
                    match &state {
                        DiscoveryState::Discovering => send_padi(config, host_uniq, tx).await?,
                        DiscoveryState::RequestSession { req } => send_padr(config, host_uniq, req, tx).await?,
                    }
                    // RFC 2516 §8. PADI and PADR each start their own backoff.
                    let delay = Duration::from_secs(DEFAULT_TIMEOUT << retries).min(MAX_DISCOVERY_DELAY);
                    timeout_sleep.as_mut().reset(Instant::now() + delay);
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

pub(super) fn extract_l2(data: &[u8]) -> Option<(&[u8; 6], u16, &[u8])> {
    let (_, rest) = data.split_first_chunk::<6>()?;
    let (src, mut payload) = rest.split_first_chunk::<6>()?;
    let ethertype = payload.try_get_u16().ok()?;
    Some((src, ethertype, payload))
}

/// RFC 2516 Appendix A defines the discovery error tags. We treat them
/// as a refusal in both PADO and PADS, after matching Host-Uniq.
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
    let Some((src_mac, ETH_P_PPOED, payload)) = extract_l2(raw) else {
        return Ok(None);
    };
    let Some(frame) = PPPoEFrame::parse(payload) else {
        return Ok(None);
    };
    if !frame.is_offer() || frame.sid != 0 {
        return Ok(None);
    }

    let mut ac_cookie = None;
    let mut relay = None;
    let mut service_matches = false;
    let mut ac_name = None;
    let mut matched = false;
    let mut error_tag = None;
    let Some(tags) = PPPoETag::parse(frame.payload) else { return Ok(None) };
    for tag in tags {
        if error_tag.is_none() {
            error_tag = discovery_tag_error(&tag);
        }
        match tag {
            PPPoETag::HostUniq(id) => matched = id == host_uniq,
            PPPoETag::AcCookie(cookie) => ac_cookie = Some(cookie),
            PPPoETag::AcName(name) if ac_name.is_none() => ac_name = Some(name),
            PPPoETag::RelaySessionId(id) if relay.is_none() => relay = Some(id),
            PPPoETag::AcName(_) | PPPoETag::RelaySessionId(_) => return Ok(None),
            PPPoETag::ServiceName(name) => service_matches |= name.is_empty(),
            _ => {}
        }
    }

    if !matched {
        tracing::debug!(iface = %config.iface_name, chain = config.chain_id, "ignoring PADO for another discovery");
        return Ok(None);
    }

    // Only the configured AC can refuse this discovery attempt.
    if let Some(allowed) = config.ac_name.as_deref().filter(|name| !name.is_empty())
        && ac_name.as_deref() != Some(allowed.as_bytes())
    {
        tracing::debug!(iface = %config.iface_name, expected_ac = %allowed, "ignoring PADO from non-matching AC");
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

    // RFC 2516 §5.2. We requested the empty Service-Name in PADI.
    if ac_name.is_none() || !service_matches {
        return Ok(None);
    }
    tracing::info!(iface = %config.iface_name, "received matching PADO");
    Ok(Some(RequestSession { server_mac: src_mac.to_vec(), ac_cookie, relay }))
}

fn handle_session_confirm(
    raw: &[u8],
    config: &PPPoEClientConfig,
    host_uniq: u32,
    server_mac: &[u8],
) -> PppoeResult<Option<u16>> {
    let Some((src_mac, ETH_P_PPOED, payload)) = extract_l2(raw) else {
        return Ok(None);
    };
    let Some(frame) = PPPoEFrame::parse(payload) else {
        return Ok(None);
    };
    if !frame.is_confirm() {
        return Ok(None);
    }
    if src_mac != server_mac {
        return Ok(None);
    }

    let mut services = 0;
    let mut matched = false;
    let mut error_tag = None;
    let Some(tags) = PPPoETag::parse(frame.payload) else { return Ok(None) };
    for tag in tags {
        if error_tag.is_none() {
            error_tag = discovery_tag_error(&tag);
        }
        match tag {
            PPPoETag::HostUniq(id) => matched = id == host_uniq,
            PPPoETag::ServiceName(_) => services += 1,
            _ => {}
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

    // Error PADS may use SID zero. Only a valid confirmation starts LCP.
    if services != 1 || frame.sid == 0 || frame.sid == 0xffff {
        tracing::error!(
            iface = %config.iface_name,
            session_id = frame.sid,
            services, "ignoring invalid PPPoE session confirmation"
        );
        return Ok(None);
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
    let frame = PPPoEFrame::get_discover_with_host_uniq(host_uniq);
    super::send_frame(&MacAddr::broadcast().octets(), config.iface_mac, ETH_P_PPOED, frame, tx)
        .await
}

async fn send_padr(
    config: &PPPoEClientConfig,
    host_uniq: u32,
    req: &RequestSession,
    tx: &mut mpsc::Sender<Vec<u8>>,
) -> PppoeResult<()> {
    tracing::info!(iface = %config.iface_name, host_uniq, "sending PADR");
    let mut frame = PPPoEFrame::get_request(host_uniq, req.ac_cookie.clone());
    // RFC 2516 Appendix A. The relay identifier is opaque, including on retry.
    if let Some(id) = &req.relay {
        PPPoETag::RelaySessionId(id.clone()).write_to(&mut frame.payload);
        frame.length = frame.payload.len() as u16;
    }
    super::send_frame(&req.server_mac, config.iface_mac, ETH_P_PPOED, frame, tx).await
}
