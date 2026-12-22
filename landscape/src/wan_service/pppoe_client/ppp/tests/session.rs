//! Exercise PPP session transitions in memory with a simulated peer.
use super::*;
use lcp::AuthProtocol;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn frame(protocol: u16, code: u8, id: u8, bytes: &[u8]) -> PointToPoint {
    PointToPoint {
        protocol,
        code,
        id,
        length: bytes.len() as u16 + 4,
        payload: bytes.to_vec(),
    }
}

// Neither NCP may start until authentication succeeds (RFC 1661 §3.5).
fn authenticate<'a>(
    cfg: &'a PPPoEClientConfig,
    protocol: AuthProtocol,
    mru: u16,
    now: Instant,
) -> PppoeResult<PppSession<'a>> {
    let mut session = PppSession::start(cfg, 7, now);
    let local = sent(&mut session);
    assert_eq!(local.payload[2..4], cfg.requested_mru.to_be_bytes());
    let mut options = vec![1, 4];
    options.extend(mru.to_be_bytes());
    match protocol {
        AuthProtocol::Pap => options.extend([3, 4, 0xc0, 0x23]),
        AuthProtocol::ChapMd5 => options.extend([3, 5, 0xc2, 0x23, 5]),
    }
    let request = frame(0xc021, 1, 8, &options);
    session.input(&request, now)?;
    assert_eq!(sent(&mut session).convert_to_payload(), request.gen_ack());
    session.input(&packet(local.gen_ack()), now)?;
    assert!(matches!(session.action(), Some(Action::LcpUp(_))));
    let reply = match protocol {
        AuthProtocol::Pap => {
            let pap = sent(&mut session);
            assert!(pap.is_pap_auth() && pap.is_request());
            assert!(sent(&mut session).is_echo_request());
            let accepted = pap.payload == b"\x04user\x04test";
            frame(0xc023, if accepted { 2 } else { 3 }, pap.id, &[0])
        }
        AuthProtocol::ChapMd5 => {
            assert!(sent(&mut session).is_echo_request());
            session.input(&frame(0xc223, 1, 9, b"\x100123456789abcdefpeer"), now)?;
            let response = sent(&mut session);
            assert!(response.is_chap() && response.code == 2 && response.id == 9);
            // RFC 1994 §4.1 hashes the ID (9), secret ("test") and challenge in order.
            let accepted = response.payload
                == b"\x10\xb8\x91\x20\xd5\x3e\x4e\x82\xb2\x4e\x5a\xdd\x3c\x9b\xf5\x28\xc1user";
            frame(0xc223, if accepted { 3 } else { 4 }, 9, &[])
        }
    };
    assert!(session.action().is_none());
    if let Err(err) = session.input(&reply, now) {
        assert!(session.action().is_none());
        return Err(err);
    }
    Ok(session)
}

fn check_auth(protocol: AuthProtocol) {
    let now = Instant::now();
    let mut cfg = config();
    let mut session = authenticate(&cfg, protocol, 1492, now).unwrap();
    assert!(sent(&mut session).is_ipcp());
    assert!(sent(&mut session).is_ipv6cp());
    cfg.password = "wrong".into();
    assert!(matches!(authenticate(&cfg, protocol, 1492, now), Err(PppoeError::AuthFailed(_))));
}

#[test]
fn pap_requires_valid_credentials_before_ncp() {
    check_auth(AuthProtocol::Pap);
}

#[test]
fn chap_requires_a_valid_response_before_ncp() {
    check_auth(AuthProtocol::ChapMd5);
}

fn complete_ipcp(session: &mut PppSession<'_>, now: Instant) -> NegotiatedSession {
    let request = sent(session);
    assert!(request.is_ipcp());
    let v6 = sent(session);
    session.input(&packet(v6.gen_reject(v6.payload.clone())), now).unwrap();
    let assigned = PointToPoint::get_ipcp_request_only_client_ip(0, CLIENT);
    session.input(&packet(request.gen_nak(assigned.payload)), now).unwrap();
    let adjusted = sent(session);
    let peer = PointToPoint::get_ipcp_request_only_client_ip(7, SERVER);
    session.input(&peer, now).unwrap();
    assert_eq!(sent(session).convert_to_payload(), peer.gen_ack());
    // IPCP reaches Opened only after both requests are acknowledged (RFC 1661 §4.1).
    assert!(session.action().is_none(), "still missing the local Ack");
    session.input(&packet(adjusted.gen_ack()), now).unwrap();
    let Some(Action::Online(config)) = session.action() else { panic!("expected link up") };
    assert!(sent(session).is_echo_request());
    config
}

#[test]
fn ipcp_publishes_both_addresses_before_peer_termination() {
    let now = Instant::now();
    let cfg = config();
    let mut session = authenticate(&cfg, AuthProtocol::Pap, 1492, now).unwrap();
    let result = complete_ipcp(&mut session, now);
    assert_eq!(result.network.client_ip, CLIENT);
    assert_eq!(result.network.server_ip, SERVER);
    let term = PointToPoint::get_termination_request(12);
    session.input(&term, now).unwrap();
    assert_eq!(sent(&mut session).convert_to_payload(), term.get_termination_ack());
    assert!(matches!(session.action(), Some(Action::PeerTerminated)));
    assert!(session.action().is_none());
}

#[test]
fn link_mtu_uses_the_smaller_of_local_and_peer_mru() {
    for (local, remote) in [(1492, 512), (512, 1492), (1492, 1492)] {
        let now = Instant::now();
        let mut cfg = config();
        cfg.requested_mru = local;
        let mut session = authenticate(&cfg, AuthProtocol::Pap, remote, now).unwrap();
        let result = complete_ipcp(&mut session, now);
        assert_eq!(result.lcp.local.mru, local);
        assert_eq!(result.lcp.peer.mru, remote);
        assert_eq!(result.lcp.mtu(), local.min(remote));
    }
}
