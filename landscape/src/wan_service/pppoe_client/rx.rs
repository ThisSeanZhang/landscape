use std::collections::VecDeque;

use tokio::sync::mpsc;

#[cfg(test)]
use super::ETH_P_PPOED;
#[cfg(test)]
use super::ETH_P_PPOES;
use super::link::{LinkEvent, PppoeLink};

pub(crate) enum SessionEvent {
    Frame(Vec<u8>),
    LinkDown,
}

/// Frames held while `next_disc()` runs over a merged test channel.
#[cfg(test)]
const MERGED_PENDING_MAX: usize = 4096;

enum RxMode<'a> {
    /// Production: the transport already split the two protocol sockets.
    Split { disc: &'a mut mpsc::Receiver<Vec<u8>>, ses: &'a mut mpsc::Receiver<Vec<u8>> },
    /// Tests: a single channel carrying both ethertypes, classified here.
    #[cfg(test)]
    Merged(&'a mut mpsc::Receiver<Vec<u8>>),
}

/// Receive side of a PPPoE link.
///
/// Discovery consumes only `0x8863` frames (`next_disc`); in split mode the
/// `0x8864` channel is left untouched, in merged mode those frames are held
/// until the session phase (`next_event`).
pub(crate) struct PppoeRx<'a> {
    mode: RxMode<'a>,
    pending_ses: VecDeque<Vec<u8>>,
}

#[cfg(test)]
fn frame_ethertype(raw: &[u8]) -> Option<u16> {
    (raw.len() >= 14).then(|| u16::from_be_bytes([raw[12], raw[13]]))
}

impl<'a> PppoeRx<'a> {
    pub(crate) fn split(
        disc: &'a mut mpsc::Receiver<Vec<u8>>,
        ses: &'a mut mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        Self {
            mode: RxMode::Split { disc, ses },
            pending_ses: VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn merged(rx: &'a mut mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            mode: RxMode::Merged(rx),
            pending_ses: VecDeque::new(),
        }
    }

    /// Drop any frames queued from a previous session before a new discovery
    /// attempt starts: stale session frames, plus stale discovery replies
    /// (PADO/PADS) that the next PADI could otherwise be matched against.
    /// Safe to drain discovery here because it runs before the new PADI.
    pub(crate) fn drain_session(&mut self) {
        self.pending_ses.clear();
        match &mut self.mode {
            RxMode::Split { disc, ses } => {
                while ses.try_recv().is_ok() {}
                while disc.try_recv().is_ok() {}
            }
            #[cfg(test)]
            RxMode::Merged(_) => {}
        }
    }

    /// Next discovery (`0x8863`) frame. Session frames are never returned here.
    pub(crate) async fn next_disc(&mut self) -> Option<Vec<u8>> {
        match &mut self.mode {
            RxMode::Split { disc, .. } => disc.recv().await,
            #[cfg(test)]
            RxMode::Merged(rx) => loop {
                let raw = rx.recv().await?;
                if frame_ethertype(&raw) == Some(ETH_P_PPOED) {
                    return Some(raw);
                }
                if self.pending_ses.len() >= MERGED_PENDING_MAX {
                    self.pending_ses.pop_front();
                }
                self.pending_ses.push_back(raw);
            },
        }
    }

    /// Next session-phase event: a `0x8864` frame, or `LinkDown` when the link
    /// state machine sees a PADT on `0x8863`.
    pub(crate) async fn next_event(&mut self, link: &mut PppoeLink) -> Option<SessionEvent> {
        if let Some(raw) = self.pending_ses.pop_front() {
            return Some(SessionEvent::Frame(raw));
        }

        match &mut self.mode {
            RxMode::Split { disc, ses } => loop {
                tokio::select! {
                    raw = disc.recv() => {
                        // The mux task feeds and closes both channels together,
                        // so a closed discovery channel means the whole link is
                        // gone (not just discovery traffic).
                        let raw = raw?;
                        if link.on_disc(&raw) == LinkEvent::LinkDown {
                            return Some(SessionEvent::LinkDown);
                        }
                    }
                    raw = ses.recv() => return raw.map(SessionEvent::Frame),
                }
            },
            #[cfg(test)]
            RxMode::Merged(rx) => loop {
                let raw = rx.recv().await?;
                match frame_ethertype(&raw) {
                    Some(ETH_P_PPOED) => {
                        if link.on_disc(&raw) == LinkEvent::LinkDown {
                            return Some(SessionEvent::LinkDown);
                        }
                    }
                    Some(ETH_P_PPOES) => return Some(SessionEvent::Frame(raw)),
                    _ => {}
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::net_proto::pppoe::PPPoEFrame;
    use std::time::Duration;
    use tokio::sync::mpsc;

    const SID: u16 = 0x0042;
    const CLIENT_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    const SERVER_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn wrap(ethertype: u16, payload: Vec<u8>) -> Vec<u8> {
        let mut frame = CLIENT_MAC.to_vec();
        frame.extend_from_slice(&SERVER_MAC);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    fn ses_frame() -> Vec<u8> {
        let frame = PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0,
            sid: SID,
            length: 0,
            payload: vec![],
        };
        wrap(ETH_P_PPOES, frame.convert_to_payload())
    }

    fn padi_frame() -> Vec<u8> {
        let frame = PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0x09,
            sid: 0,
            length: 0,
            payload: vec![],
        };
        wrap(ETH_P_PPOED, frame.convert_to_payload())
    }

    fn padt_frame() -> Vec<u8> {
        wrap(ETH_P_PPOED, PPPoEFrame::get_padt(SID).convert_to_payload())
    }

    fn pppoe_ethertype(frame: &[u8]) -> u16 {
        u16::from_be_bytes([frame[12], frame[13]])
    }

    #[tokio::test]
    async fn merged_next_disc_holds_session_frames_until_session_phase() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut io = PppoeRx::merged(&mut rx);

        // The AC's first LCP frame is read before PADS: it must be held.
        tx.send(ses_frame()).await.unwrap();
        tx.send(padi_frame()).await.unwrap();

        let disc = io.next_disc().await.expect("discovery frame");
        assert_eq!(pppoe_ethertype(&disc), ETH_P_PPOED);

        let mut link = PppoeLink::new();
        match io.next_event(&mut link).await {
            Some(SessionEvent::Frame(frame)) => {
                assert_eq!(pppoe_ethertype(&frame), ETH_P_PPOES)
            }
            _ => panic!("buffered session frame must be released after discovery"),
        }
    }

    #[tokio::test]
    async fn drain_session_drops_frames_held_from_a_previous_session() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut io = PppoeRx::merged(&mut rx);

        tx.send(ses_frame()).await.unwrap();
        tx.send(padi_frame()).await.unwrap();
        let _ = io.next_disc().await.expect("discovery frame");

        io.drain_session();

        let mut link = PppoeLink::new();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), io.next_event(&mut link))
                .await
                .is_err(),
            "stale session frames must be discarded before a new discovery"
        );
    }

    #[tokio::test]
    async fn split_drain_session_drops_queued_session_frames() {
        let (_disc_tx, mut disc_rx) = mpsc::channel(8);
        let (ses_tx, mut ses_rx) = mpsc::channel(8);
        let mut io = PppoeRx::split(&mut disc_rx, &mut ses_rx);

        ses_tx.send(ses_frame()).await.unwrap();
        io.drain_session();

        let mut link = PppoeLink::new();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), io.next_event(&mut link))
                .await
                .is_err(),
            "split drain must discard session frames queued from a previous session"
        );
    }

    #[tokio::test]
    async fn split_drain_session_drops_stale_discovery_frames() {
        let (disc_tx, mut disc_rx) = mpsc::channel(8);
        let (_ses_tx, mut ses_rx) = mpsc::channel(8);
        let mut io = PppoeRx::split(&mut disc_rx, &mut ses_rx);

        disc_tx.send(padi_frame()).await.unwrap();

        io.drain_session();

        assert!(
            tokio::time::timeout(Duration::from_millis(20), io.next_disc()).await.is_err(),
            "stale discovery replies must be discarded before a new PADI"
        );
    }

    #[tokio::test]
    async fn split_padt_is_link_down_and_session_frames_still_pass() {
        let (disc_tx, mut disc_rx) = mpsc::channel(8);
        let (ses_tx, mut ses_rx) = mpsc::channel(8);
        let ctx =
            super::super::link::SessionCtx { session_id: SID, server_mac: SERVER_MAC.to_vec() };
        let mut link = PppoeLink::for_session(&ctx);
        let mut io = PppoeRx::split(&mut disc_rx, &mut ses_rx);

        disc_tx.send(padt_frame()).await.unwrap();
        assert!(matches!(io.next_event(&mut link).await, Some(SessionEvent::LinkDown)));

        ses_tx.send(ses_frame()).await.unwrap();
        match io.next_event(&mut link).await {
            Some(SessionEvent::Frame(frame)) => {
                assert_eq!(pppoe_ethertype(&frame), ETH_P_PPOES)
            }
            _ => panic!("session frame must still be delivered"),
        }
    }
}
