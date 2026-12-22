use bytes::{Buf, BufMut};
use landscape_common::net::MacAddr;
use landscape_common::net_proto::ppp::PointToPoint;
use landscape_common::net_proto::pppoe::PPPoEFrame;

use uuid::Uuid;

mod driver;
mod error;
mod link;
mod ppp;
mod runtime;
mod rx;
mod system;
#[cfg(test)]
mod test_support;

#[cfg(test)]
mod test_lcp;

#[cfg(test)]
mod test_negotiation;

#[cfg(test)]
mod test_runtime;

pub use error::PppoeError;
pub use runtime::run;
pub use system::NativeSessions;

pub(crate) type PppoeResult<T> = Result<T, PppoeError>;

pub const DEFAULT_TIMEOUT: u64 = 3;
pub const LCP_ECHO_INTERVAL: u64 = 20;
pub const DEFAULT_CLIENT_MRU: u16 = 1492;
pub const ETH_P_PPOED: u16 = 0x8863;
pub const ETH_P_PPOES: u16 = 0x8864;

#[derive(Clone, Debug)]
pub struct PPPoEClientConfig {
    pub link_id: Uuid,
    /// eBPF chain slot of the owning wan link.
    pub chain_id: u16,
    pub index: u32,
    pub iface_name: String,
    pub iface_mac: MacAddr,
    pub peer_id: String,
    pub password: String,
    pub requested_mru: u16,
    pub ac_name: Option<String>,
    /// LCP echo keepalive interval in seconds. `None` uses the default
    /// `LCP_ECHO_INTERVAL` (20 s). Tests use a smaller value to speed up
    /// link-loss detection.
    pub lcp_echo_interval: Option<u64>,
    /// Base backoff (seconds) between redial attempts after a failed session.
    /// `None` uses bounded exponential backoff starting at 5 s and capped at
    /// 300 s (5 s -> 10 s -> 20 s -> 40 s -> 80 s -> 160 s -> 300 s); an
    /// explicit `Some(base)` uses bounded exponential backoff starting at
    /// `base` and capped at `max(300 s, base)`. Physical carrier recovery
    /// (`LOWER_UP`) interrupts an active backoff wait (or a backoff entered
    /// after a failed dial during which carrier recovered) immediately. Tests
    /// use a smaller value to speed up reconnect scenarios.
    pub redial_backoff_base_secs: Option<u64>,
}

impl PPPoEClientConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        link_id: Uuid,
        index: u32,
        iface_name: String,
        iface_mac: MacAddr,
        peer_id: String,
        password: String,
        requested_mru: u16,
        ac_name: Option<String>,
    ) -> Self {
        Self {
            link_id,
            chain_id: 0,
            index,
            iface_name,
            iface_mac,
            peer_id,
            password,
            requested_mru: if requested_mru == 0 {
                DEFAULT_CLIENT_MRU
            } else {
                requested_mru.min(DEFAULT_CLIENT_MRU)
            },
            ac_name,
            lcp_echo_interval: None,
            redial_backoff_base_secs: None,
        }
    }
}

pub(crate) const MAX_DISCOVERY_RETRIES: u8 = 5;
pub(crate) const MAX_LCP_RETRIES: u8 = 5;
/// Consecutive unanswered LCP echo requests before the session is
/// considered dead. Shared by the negotiation and keepalive phases.
pub(crate) const MAX_ECHO_FAILURES: u8 = 5;

/// RFC 1661 §§4.5–4.6 recommend a Max-Failure limit of five Naks without
/// an intervening Ack. We also bound incoming Naks to prevent endless retries.
pub(crate) const MAX_NAK_LOOPS: u8 = 5;

/// LCP option types (RFC 1661 §6).
pub(crate) const OPT_MRU: u8 = 1;
pub(crate) const OPT_AUTH: u8 = 3;
pub(crate) const OPT_MAGIC: u8 = 5;

async fn send_frame(
    dst: &[u8],
    src: MacAddr,
    ethertype: u16,
    frame: PPPoEFrame,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) -> PppoeResult<()> {
    let mut packet = Vec::with_capacity(14 + PPPoEFrame::HEADER_LEN + frame.payload.len());
    packet.put_slice(dst);
    packet.put_slice(&src.octets());
    packet.put_u16(ethertype);
    frame.write_to(&mut packet);
    tx.send(packet).await.map_err(|_| PppoeError::ChannelClosed)
}

pub(crate) async fn send_pppoe_session_frame(
    server_mac: &[u8],
    src_mac: MacAddr,
    session_id: u16,
    payload: Vec<u8>,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    let frame = PPPoEFrame {
        ver: 1,
        t: 1,
        code: 0,
        sid: session_id,
        length: payload.len() as u16,
        payload,
    };
    send_frame(server_mac, src_mac, ETH_P_PPOES, frame, tx).await
}

/// Send PADT on the discovery EtherType (RFC 2516 §§5, 5.5). Callers
/// already tearing down a session may ignore transmission errors.
pub(crate) async fn send_padt(
    server_mac: &[u8],
    src_mac: MacAddr,
    session_id: u16,
    tx: &mut tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(), PppoeError> {
    let frame = PPPoEFrame::get_padt(session_id);
    send_frame(server_mac, src_mac, ETH_P_PPOED, frame, tx).await
}

/// An inbound frame for an established PPPoE session.
pub(crate) enum SessionPacket {
    /// PADT ends the session immediately (RFC 2516 §5.5).
    Padt,
    Ppp(PointToPoint),
    Unsupported(Vec<u8>),
}

/// Parse a raw ethernet frame into a [`SessionPacket`] for the given
/// session. Accepts session data (0x8864) and PADT (0x8863, or defensively
/// also on 0x8864). Only frames whose ethernet source MAC is the
/// established peer's are considered.
pub(crate) fn parse_session_packet(
    raw: &[u8],
    session_id: u16,
    server_mac: &[u8],
) -> Option<SessionPacket> {
    let (src, ethertype, payload) = link::extract_l2(raw)?;
    // Only frames from the established peer count: on a shared medium a
    // stray PADT from another host (session-id collision or broadcast)
    // must not tear down our session.
    if src != server_mac {
        return None;
    }
    if ethertype != ETH_P_PPOES && ethertype != ETH_P_PPOED {
        return None;
    }
    let frame = PPPoEFrame::parse(payload)?;
    if frame.is_terminate() {
        // PADT identifies the session to close (RFC 2516 §5.5).
        // Match the ID assigned in PADS (§5.4), even for a known peer MAC.
        if frame.sid == session_id {
            return Some(SessionPacket::Padt);
        }
        return None;
    }
    if ethertype != ETH_P_PPOES || frame.code != 0 || frame.sid != session_id {
        return None;
    }
    // Unknown protocols need not carry a PPP control header (RFC 1661 §§2, 5.7).
    let protocol = (&frame.payload[..]).try_get_u16().ok()?;
    match protocol {
        0xc021 | 0x8021 | 0x8057 | 0xc023 | 0xc223 => {
            PointToPoint::new(frame.payload).map(SessionPacket::Ppp)
        }
        0x0021 | 0x0057 => None,
        _ if protocol & 0x0101 == 1 => Some(SessionPacket::Unsupported(frame.payload.to_vec())),
        _ => None,
    }
}

/// An Echo-Reply carries a four-byte Magic-Number and optional data
/// (RFC 1661 §5.8). The peer uses zero if it did not negotiate one (§6.4).
pub(crate) fn echo_reply_is_valid_liveness(ppp: &PointToPoint, peer_magic: u32) -> bool {
    ppp.payload.starts_with(&peer_magic.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const FOREIGN_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
    const SID: u16 = 0x0042;

    fn wrap_eth(src: &[u8], ethertype: u16, payload: Vec<u8>) -> Vec<u8> {
        let mut packet = SERVER_MAC.to_vec();
        packet.extend_from_slice(src);
        packet.extend(ethertype.to_be_bytes());
        packet.extend(payload);
        packet
    }

    fn session_frame(sid: u16, ppp_payload: Vec<u8>) -> Vec<u8> {
        let frame = PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0,
            sid,
            length: ppp_payload.len() as u16,
            payload: ppp_payload,
        };
        frame.convert_to_payload()
    }

    fn echo_reply_payload(magic: u32) -> Vec<u8> {
        PointToPoint {
            protocol: 0xc021,
            code: 10,
            id: 1,
            length: 8,
            payload: magic.to_be_bytes().to_vec(),
        }
        .convert_to_payload()
    }

    #[test]
    fn echo_reply_liveness_validation() {
        let reply = |payload: Vec<u8>| PointToPoint {
            protocol: 0xc021,
            code: 10,
            id: 1,
            length: payload.len() as u16 + 4,
            payload,
        };

        // Peer magic: valid liveness evidence
        assert!(echo_reply_is_valid_liveness(
            &reply(0xFEED_FACE_u32.to_be_bytes().to_vec()),
            0xFEED_FACE
        ));
        // Our own magic: looped link, must not count (RFC 1661 §6.4)
        assert!(!echo_reply_is_valid_liveness(
            &reply(0xDEAD_BEEF_u32.to_be_bytes().to_vec()),
            0xFEED_FACE
        ));
        // Trailing Data beyond the Magic-Number is legal (RFC 1661 §5.8).
        assert!(echo_reply_is_valid_liveness(&reply(vec![1, 2, 3, 4, 5]), 0x0102_0304));
        // A 16-byte reply with a Magic-Number, RTT marker, seconds and nanoseconds.
        let mut rtt = 0xFEED_FACE_u32.to_be_bytes().to_vec();
        rtt.extend(0x5254_5443_u32.to_be_bytes());
        rtt.extend(1_700_000_000u32.to_be_bytes());
        rtt.extend(123_456u32.to_be_bytes());
        assert!(echo_reply_is_valid_liveness(&reply(rtt), 0xFEED_FACE));
        // Our own magic plus trailing data is still looped-link evidence.
        let mut looped = 0xDEAD_BEEF_u32.to_be_bytes().to_vec();
        looped.extend([0, 0, 0, 0]);
        assert!(!echo_reply_is_valid_liveness(&reply(looped), 0xFEED_FACE));
        // No Magic-Number at all
        assert!(!echo_reply_is_valid_liveness(&reply(vec![]), 0xFEED_FACE));
        // Truncated magic
        assert!(!echo_reply_is_valid_liveness(&reply(vec![1, 2, 3]), 0xFEED_FACE));
    }

    #[test]
    fn padt_from_server_mac_accepted() {
        let raw =
            wrap_eth(&SERVER_MAC, ETH_P_PPOED, PPPoEFrame::get_padt(SID).convert_to_payload());
        assert!(
            matches!(parse_session_packet(&raw, SID, &SERVER_MAC), Some(SessionPacket::Padt)),
            "PADT from the established peer must terminate the session"
        );
    }

    #[test]
    fn broadcast_padt_sid_zero_from_server_mac_ignored() {
        // A zero ID does not match the established session (RFC 2516 §5.5).
        let raw = wrap_eth(&SERVER_MAC, ETH_P_PPOED, PPPoEFrame::get_padt(0).convert_to_payload());
        assert!(
            parse_session_packet(&raw, SID, &SERVER_MAC).is_none(),
            "a PADT with broadcast sid 0 must be ignored even from the established peer"
        );
    }

    #[test]
    fn padt_from_foreign_mac_ignored() {
        let raw =
            wrap_eth(&FOREIGN_MAC, ETH_P_PPOED, PPPoEFrame::get_padt(SID).convert_to_payload());
        assert!(
            parse_session_packet(&raw, SID, &SERVER_MAC).is_none(),
            "a PADT with our session id but a foreign source MAC must be ignored"
        );
    }

    #[test]
    fn padt_for_other_session_from_server_mac_ignored() {
        let raw =
            wrap_eth(&SERVER_MAC, ETH_P_PPOED, PPPoEFrame::get_padt(0x7777).convert_to_payload());
        assert!(parse_session_packet(&raw, SID, &SERVER_MAC).is_none());
    }

    #[test]
    fn session_data_from_server_mac_parsed() {
        let raw = wrap_eth(&SERVER_MAC, ETH_P_PPOES, session_frame(SID, echo_reply_payload(1)));
        assert!(matches!(
            parse_session_packet(&raw, SID, &SERVER_MAC),
            Some(SessionPacket::Ppp(_))
        ));
    }

    #[test]
    fn session_data_from_foreign_mac_ignored() {
        let raw = wrap_eth(&FOREIGN_MAC, ETH_P_PPOES, session_frame(SID, echo_reply_payload(1)));
        assert!(
            parse_session_packet(&raw, SID, &SERVER_MAC).is_none(),
            "session data from a foreign source MAC must be ignored"
        );
    }

    #[test]
    fn unknown_protocol_does_not_require_a_control_header() {
        let mut raw =
            wrap_eth(&SERVER_MAC, ETH_P_PPOES, session_frame(SID, vec![0x80, 0xfd, 0x42]));
        assert!(
            matches!(parse_session_packet(&raw,SID,&SERVER_MAC), Some(SessionPacket::Unsupported(bytes)) if bytes == [0x80,0xfd,0x42])
        );
        raw[15] = 0x07;
        assert!(parse_session_packet(&raw, SID, &SERVER_MAC).is_none());
        raw[15] = 0;
        raw[14] = 0x21;
        assert!(parse_session_packet(&raw, SID, &SERVER_MAC).is_none());
    }
}
