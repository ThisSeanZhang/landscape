//! The sole async driver for a confirmed PPPoE session.
use super::link::{PppoeLink, SessionCtx};
use super::ppp::{Action, NegotiatedLcp, NegotiatedSession, PppSession, RETRY};
use super::rx::{PppoeRx, SessionEvent};
use super::{
    PPPoEClientConfig, PppoeError, PppoeResult, SessionPacket, parse_session_packet, send_padt,
    send_pppoe_session_frame,
};
use landscape_common::net_proto::ppp::PointToPoint;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout_at};
use tokio_util::sync::CancellationToken;

pub(super) enum Transition {
    Opened(NegotiatedLcp),
    Down,
    Online(NegotiatedSession),
}

pub(super) struct Driver<'a, 'rx> {
    pub config: &'a PPPoEClientConfig,
    pub ctx: &'a SessionCtx,
    pub tx: &'a mut mpsc::Sender<Vec<u8>>,
    pub rx: &'a mut PppoeRx<'rx>,
    pub link: &'a mut PppoeLink,
    pub stop: CancellationToken,
}

impl Driver<'_, '_> {
    async fn send(&mut self, packet: Vec<u8>) -> PppoeResult<()> {
        send_pppoe_session_frame(
            &self.ctx.server_mac,
            self.config.iface_mac,
            self.ctx.session_id,
            packet,
            self.tx,
        )
        .await
    }

    async fn receive(&mut self) -> PppoeResult<SessionPacket> {
        loop {
            let raw = match self.rx.next_event(self.link).await {
                None => return Err(PppoeError::ChannelClosed),
                Some(SessionEvent::LinkDown) => return Err(PppoeError::PadtReceived),
                Some(SessionEvent::Frame(raw)) => raw,
            };
            match parse_session_packet(&raw, self.ctx.session_id, &self.ctx.server_mac) {
                Some(packet) => return Ok(packet),
                None => continue,
            }
        }
    }

    pub async fn next(&mut self, session: &mut PppSession<'_>) -> PppoeResult<Transition> {
        let stop = self.stop.clone();
        loop {
            while let Some(action) = session.action() {
                match action {
                    Action::Send(frame) => self.send(frame).await?,
                    Action::LcpUp(lcp) => return Ok(Transition::Opened(lcp)),
                    Action::Down => return Ok(Transition::Down),
                    Action::Online(config) => return Ok(Transition::Online(config)),
                    Action::PeerTerminated => return Err(PppoeError::PeerTerminated),
                }
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Err(PppoeError::ServiceStopped),
                _ = sleep_until(session.deadline().into()) => session.timeout(Instant::now().into_std())?,
                packet = self.receive() => match packet? {
                    SessionPacket::Ppp(p) => session.input(&p,Instant::now().into_std())?,
                    SessionPacket::Unsupported(raw) => session.unsupported(&raw),
                    SessionPacket::Padt => return Err(PppoeError::PadtReceived),
                },
            }
        }
    }

    // RFC 1661 §§3.7, 4.6, 5.5. A passive close waits one Restart
    // interval after our Ack. An active close sends at most Max-Terminate requests.
    pub async fn close(&mut self, reason: &PppoeError) {
        if matches!(reason, PppoeError::PadtReceived) {
            return;
        }
        let mut passive = matches!(reason, PppoeError::PeerTerminated);
        const MAX_TERMINATE: u8 = 2;
        let term = PointToPoint::get_termination_request(0);
        let mut attempts = 0;
        'closing: loop {
            if !passive {
                if attempts == MAX_TERMINATE || self.send(term.convert_to_payload()).await.is_err()
                {
                    break;
                }
                attempts += 1;
            }
            let until = Instant::now() + RETRY;
            loop {
                match timeout_at(until, self.receive()).await {
                    Err(_) if passive => break 'closing,
                    Err(_) => break,
                    Ok(Err(PppoeError::PadtReceived)) | Ok(Ok(SessionPacket::Padt)) => return,
                    Ok(Err(_)) => break 'closing,
                    Ok(Ok(SessionPacket::Ppp(p))) if p.is_lcp_config() => {
                        if p.is_termination() {
                            let _ = self.send(p.get_termination_ack()).await;
                            if !passive {
                                passive = true;
                                break;
                            }
                        } else if !passive && p.is_termination_ack() && p.id == term.id {
                            break 'closing;
                        }
                    }
                    _ => {}
                }
            }
        }
        let _ =
            send_padt(&self.ctx.server_mac, self.config.iface_mac, self.ctx.session_id, self.tx)
                .await;
    }
}
