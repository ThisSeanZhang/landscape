//! The sole async driver for a confirmed PPPoE session.
use super::link::{PppoeLink, SessionCtx};
use super::ppp::{Action, NegotiatedLcp, NegotiatedSession, PppSession};
use super::rx::{PppoeRx, SessionEvent};
use super::{
    PPPoEClientConfig, PppoeError, PppoeResult, SessionPacket, parse_session_packet, send_padt,
    send_pppoe_session_frame,
};
use landscape_common::net_proto::ppp::PointToPoint;
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, sleep_until, timeout};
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

    async fn receive(&mut self) -> PppoeResult<PointToPoint> {
        loop {
            let raw = match self.rx.next_event(self.link).await {
                None => return Err(PppoeError::ChannelClosed),
                Some(SessionEvent::LinkDown) => return Err(PppoeError::PadtReceived),
                Some(SessionEvent::Frame(raw)) => raw,
            };
            match parse_session_packet(&raw, self.ctx.session_id, &self.ctx.server_mac) {
                Some(SessionPacket::Ppp(p)) => return Ok(p),
                Some(SessionPacket::Padt) => return Err(PppoeError::PadtReceived),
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
                packet = self.receive() => session.input(&packet?,Instant::now().into_std())?,
            }
        }
    }

    pub async fn hangup(&mut self) {
        let term = PointToPoint::get_termination_request(0);
        if self.send(term.convert_to_payload()).await.is_ok() {
            let wait = async {
                loop {
                    let p = self.receive().await?;
                    if p.is_lcp_config() && p.is_termination_ack() && p.id == term.id {
                        return Ok::<_, PppoeError>(());
                    }
                }
            };
            if matches!(
                timeout(Duration::from_secs(2), wait).await,
                Ok(Err(PppoeError::PadtReceived))
            ) {
                return;
            }
        }
        let _ =
            send_padt(&self.ctx.server_mac, self.config.iface_mac, self.ctx.session_id, self.tx)
                .await;
    }
}
