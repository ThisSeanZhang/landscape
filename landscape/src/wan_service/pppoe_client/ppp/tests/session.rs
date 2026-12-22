//! Exercise PPP session transitions in memory with a simulated peer.
use super::super::super::{MAX_ECHO_FAILURES, MAX_LCP_RETRIES};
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
    if !session.actions.is_empty() {
        let v6 = sent(session);
        assert!(v6.is_ipv6cp());
        session.input(&packet(v6.gen_reject(v6.payload.clone())), now).unwrap();
    }
    finish_ipcp(session, request, now)
}

fn finish_ipcp(
    session: &mut PppSession<'_>,
    request: PointToPoint,
    now: Instant,
) -> NegotiatedSession {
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
        assert_eq!(session.actions.len(), if local.min(remote) < 1280 { 1 } else { 2 });
        let result = complete_ipcp(&mut session, now);
        assert_eq!(result.lcp.local.mru, local);
        assert_eq!(result.lcp.peer.mru, remote);
        assert_eq!(result.lcp.mtu(), local.min(remote));
    }
}

#[test]
fn ipcp_retry_after_online() {
    let now = Instant::now();
    let cfg = config();
    let mut session = authenticate(&cfg, AuthProtocol::Pap, 1492, now).unwrap();
    complete_ipcp(&mut session, now);
    let peer = PointToPoint::get_ipcp_request_only_client_ip(7, SERVER);
    session.input(&peer, now).unwrap();
    assert_eq!(sent(&mut session).convert_to_payload(), peer.gen_ack());
    assert!(session.action().is_none());
    let changed = PointToPoint::get_ipcp_request_only_client_ip(8, Ipv4Addr::new(10, 0, 0, 99));
    session.input(&changed, now).unwrap();
    assert!(matches!(session.action(), Some(Action::Down)));
    let req = sent(&mut session);
    assert!(req.is_ipcp() && req.is_request());
    assert_eq!(sent(&mut session).convert_to_payload(), changed.gen_ack());
    assert!(session.action().is_none());
    session.input(&packet(req.gen_ack()), now).unwrap();
    let Some(Action::Online(online)) = session.action() else { panic!("expected updated link") };
    assert_eq!(online.network.server_ip.octets(), [10, 0, 0, 99]);
}

#[test]
fn chap_after_online() {
    let now = Instant::now();
    let cfg = config();
    let mut session = authenticate(&cfg, AuthProtocol::ChapMd5, 1492, now).unwrap();
    complete_ipcp(&mut session, now);
    session.input(&frame(0xc223, 1, 10, b"\x10abcdefghijklmnoppeer"), now).unwrap();
    let response = sent(&mut session);
    assert!(response.is_chap() && response.code == 2 && response.id == 10);
    session.input(&frame(0xc223, 3, 10, &[]), now).unwrap();
    assert!(session.action().is_none());
    session.input(&frame(0xc223, 1, 11, b"\x04abcdpeer"), now).unwrap();
    assert_eq!(sent(&mut session).id, 11);
    assert!(matches!(
        session.input(&frame(0xc223, 4, 11, &[]), now),
        Err(PppoeError::AuthFailed(_))
    ));
}

#[test]
fn zero_magic() {
    let now = Instant::now();
    let (mut fsm, _) = start(now);
    let request = packet(PointToPoint::request_mru_with_auth(3, 1492, 0, 0xc023));
    let reply = packet(fsm.input(&request, now).unwrap().unwrap());
    assert!(reply.is_nak(), "zero Magic-Number got code {}", reply.code);
}

#[test]
fn rfc1334_pap_retransmission_changes_id() {
    let now = Instant::now();
    let cfg = config();
    let (mut s, first) = open(&cfg, now);
    s.timeout(now + RETRY).unwrap();
    let second = sent(&mut s);
    assert!(second.is_pap_auth());
    assert_ne!(first.id, second.id);
    s.input(&packet(first.gen_ack()), now + RETRY).unwrap();
    assert!(s.action().is_none());
    s.input(&packet(second.gen_ack()), now + RETRY).unwrap();
    assert!(sent(&mut s).is_ipcp());
}

#[test]
fn rfc4638_default_mru_ceiling() {
    let now = Instant::now();
    let (mut fsm, _) = start(now);
    let req = packet(PointToPoint::request_mru_with_auth(1, 1500, 42, 0xc023));
    let reply = packet(fsm.input(&req, now).unwrap().unwrap());
    assert!(reply.is_nak());
    assert_eq!(reply.payload, [1, 4, 5, 0xd4]);
}

fn v6_response(collision: bool) -> PointToPoint {
    let now = Instant::now();
    let (mut n, mut requests) = Network::start(1492, 1, now);
    let iid =
        if collision { packet(requests.pop().unwrap()).payload[2..].to_vec() } else { vec![0; 8] };
    let req = PointToPoint::get_ipv6cp_request(iid, 2);
    packet(n.input(&req, now).unwrap().remove(0))
}

#[test]
fn rfc5072_iid_collision() {
    assert!(v6_response(true).is_nak());
}
#[test]
fn rfc5072_zero_peer_iid() {
    assert!(v6_response(false).is_nak());
}

#[test]
fn rfc1332_no_zero_peer_address_ack() {
    let now = Instant::now();
    let (mut n, _) = Network::start(1492, 1, now);
    let req = PointToPoint::get_ipcp_request_only_client_ip(2, Ipv4Addr::UNSPECIFIED);
    let reply = packet(n.input(&req, now).unwrap().remove(0));
    assert!(!reply.is_ack(), "acknowledged a request for address assignment as 0.0.0.0");
}

#[test]
fn rfc1661_unknown_code() {
    let now = Instant::now();
    let cfg = config();
    let mut s = authenticate(&cfg, AuthProtocol::Pap, 1492, now).unwrap();
    complete_ipcp(&mut s, now);
    s.input(&frame(0xc021, 126, 42, &[]), now).unwrap();
    let reject = sent(&mut s);
    assert_eq!(reject.code, 7);
    assert_eq!(reject.payload, [126, 42, 0, 4]);
}

#[test]
fn rfc1661_unsupported_protocol() {
    let now = Instant::now();
    let cfg = config();
    let mut s = authenticate(&cfg, AuthProtocol::Pap, 1492, now).unwrap();
    complete_ipcp(&mut s, now);
    s.input(&frame(0x80fd, 1, 42, &[]), now).unwrap();
    let reject = sent(&mut s);
    assert_eq!(reject.code, 8);
    assert_eq!(reject.payload, [0x80, 0xfd, 1, 42, 0, 4]);
}

#[test]
fn rfc1661_unsolicited_terminate_ack() {
    let now = Instant::now();
    let cfg = config();
    let mut s = authenticate(&cfg, AuthProtocol::Pap, 1492, now).unwrap();
    complete_ipcp(&mut s, now);
    s.input(&frame(0xc021, 6, 42, &[]), now).unwrap();
    assert!(matches!(s.action(), Some(Action::Down)), "expected restart of LCP");
}

#[test]
fn rfc1332_ipcp_terminate_ack() {
    let now = Instant::now();
    let (mut n, _) = Network::start(1492, 1, now);
    let req = frame(0x8021, 5, 42, &[]);
    let mut replies = n.input(&req, now).unwrap();
    assert_eq!(replies.remove(0), req.get_termination_ack());
    assert!(packet(replies.remove(0)).is_request());
}

#[test]
fn rfc1661_ack_refreshes_restart_counter() {
    let mut now = Instant::now();
    let (mut fsm, request) = start(now);
    for _ in 0..MAX_LCP_RETRIES {
        now += RETRY;
        assert!(fsm.timeout(now).unwrap().is_some());
    }
    fsm.input(&packet(request.gen_ack()), now).unwrap();
    assert!(matches!(fsm.timeout(now + RETRY), Ok(Some(_))), "no retries left after receiving Ack");
}

#[test]
fn rfc1661_reflected_magic_proposal() {
    let now = Instant::now();
    let (mut fsm, req) = start(now);
    let collision = packet(PointToPoint::request_mru_with_auth(2, 1492, 7, 0xc023));
    let proposal = packet(fsm.input(&collision, now).unwrap().unwrap());
    assert!(proposal.is_nak());
    let incoming = packet(req.gen_nak(proposal.payload.clone()));
    let next = packet(fsm.input(&incoming, now).unwrap().unwrap());
    assert_ne!(
        &next.payload[4..],
        proposal.payload.as_slice(),
        "reused last suggested Magic-Number"
    );
}

#[test]
fn rfc1661_code_reject_of_configure_request() {
    let now = Instant::now();
    let (mut fsm, req) = start(now);
    let reject = frame(0xc021, 7, 9, &req.convert_to_payload()[2..]);
    assert!(matches!(fsm.input(&reject, now), Err(PppoeError::LcpConfigRejected)));
}

#[test]
fn rfc1661_opened_ncp_restarts_on_new_request() {
    let now = Instant::now();
    let (mut net, mut requests) = Network::start(1492, 1, now);
    let addr = PointToPoint::get_ipcp_request_only_client_ip(0, CLIENT);
    let nak = packet(packet(requests.remove(0)).gen_nak(addr.payload));
    let adjusted = packet(net.input(&nak, now).unwrap().remove(0));
    net.input(&packet(adjusted.gen_ack()), now).unwrap();
    let initial = PointToPoint::get_ipcp_request_only_client_ip(4, SERVER);
    assert!(packet(net.input(&initial, now).unwrap().remove(0)).is_ack());
    let changed = PointToPoint::get_ipcp_request_only_client_ip(5, Ipv4Addr::new(10, 0, 0, 99));
    net.input(&changed, now).unwrap();
    net.reject_v6();
    assert!(
        net.result(false).is_none(),
        "new peer address published without fresh mutual agreement"
    );
}

#[test]
fn pap_limits_apply_to_encoded_bytes() {
    let mut cfg = config();
    cfg.peer_id = "测".repeat(86);
    assert!(matches!(
        authenticate(&cfg, AuthProtocol::Pap, 1492, Instant::now()),
        Err(PppoeError::AuthFailed(_))
    ));
    assert!(PointToPoint::gen_pap(&"测".repeat(85), &"a".repeat(255)).is_some());
    assert!(PointToPoint::gen_pap("user", &"a".repeat(256)).is_none());
}

#[test]
fn protocol_reject_respects_the_peer_mru_and_authentication_phase() {
    let cfg = config();
    let now = Instant::now();
    let (mut pending, _) = open(&cfg, now);
    let raw = vec![0x41; 512];
    pending.unsupported(&raw);
    assert!(pending.action().is_none());
    let mut s = authenticate(&cfg, AuthProtocol::Pap, 128, now).unwrap();
    complete_ipcp(&mut s, now);
    s.unsupported(&raw);
    let reject = sent(&mut s);
    assert_eq!((reject.protocol, reject.code, reject.length), (0xc021, 8, 128));
    assert_eq!(reject.payload, raw[..124]);
    s.input(&PointToPoint::get_ipv6cp_request(vec![1; 8], 3), now).unwrap();
    let reject = sent(&mut s);
    assert_eq!(reject.code, 8);
    assert_eq!(&reject.payload[..2], &[0x80, 0x57]);
}

#[test]
fn echo_requires_pending_id_and_negotiated_magic() {
    for (local, peer) in [(7, 42u32), (0, 0)] {
        let mut now = Instant::now();
        let mut echo = Echo::new(local, peer, RETRY, now);
        let mut probe = packet(echo.probe(now).unwrap().unwrap());
        for _ in 0..MAX_ECHO_FAILURES {
            echo.input(&packet(probe.gen_reply_with_magic(peer)));
            now += RETRY;
            probe = packet(echo.probe(now).unwrap().unwrap());
        }
        for _ in 1..MAX_ECHO_FAILURES {
            echo.input(&frame(0xc021, 10, 0, &peer.to_be_bytes()));
            echo.input(&packet(probe.gen_reply_with_magic(peer + 1)));
            now += RETRY;
            probe = packet(echo.probe(now).unwrap().unwrap());
        }
        assert!(matches!(echo.probe(now + RETRY), Err(PppoeError::EchoFailed(_))));
    }
}

#[test]
fn rejecting_echo_stops_probes_without_closing_lcp() {
    let now = Instant::now();
    let mut echo = Echo::new(7, 42, RETRY, now);
    let probe = echo.probe(now).unwrap().unwrap();
    echo.input(&frame(0xc021, 7, 42, &probe[2..]));
    assert!(echo.probe(now + RETRY).unwrap().is_none());
}

#[test]
fn ack_only_peer_cannot_keep_negotiation_open_forever() {
    let mut now = Instant::now();
    let (mut fsm, mut request) = start(now);
    for _ in 0..=MAX_LCP_RETRIES {
        fsm.input(&packet(request.gen_ack()), now).unwrap();
        now += RETRY;
        match fsm.timeout(now) {
            Ok(Some(next)) => request = packet(next),
            Err(PppoeError::LcpTimeout) => return,
            _ => panic!("expected another request or timeout"),
        }
    }
    panic!("peer never supplied its own configuration");
}

#[test]
fn ipv6cp_nak_cannot_assign_the_already_agreed_peer_identifier() {
    let now = Instant::now();
    let (mut n, mut requests) = Network::start(1492, 1, now);
    let req = packet(requests.pop().unwrap());
    let peer = PointToPoint::get_ipv6cp_request(vec![1; 8], 2);
    assert_eq!(n.input(&peer, now).unwrap(), [peer.gen_ack()]);
    let nak = packet(req.gen_nak(peer.payload.clone()));
    let next = packet(n.input(&nak, now).unwrap().pop().unwrap());
    assert_ne!(next.payload, peer.payload);
    assert_ne!(&next.payload[2..], &[0; 8]);
}

#[test]
fn ipv6cp_can_close_and_reopen_without_repeating_ipcp() {
    let now = Instant::now();
    let cfg = config();
    let mut session = authenticate(&cfg, AuthProtocol::Pap, 1492, now).unwrap();
    let ip = sent(&mut session);
    let v6 = sent(&mut session);
    let peer = PointToPoint::get_ipv6cp_request(vec![1; 8], 11);
    session.input(&packet(v6.gen_ack()), now).unwrap();
    session.input(&peer, now).unwrap();
    assert_eq!(sent(&mut session).convert_to_payload(), peer.gen_ack());
    let online = finish_ipcp(&mut session, ip, now);
    assert_eq!(online.network.ipv6cp_server_id, Some([1; 8]));

    let close = frame(0x8057, 5, 12, &[]);
    session.input(&close, now).unwrap();
    assert!(matches!(session.action(), Some(Action::Down)));
    assert_eq!(sent(&mut session).convert_to_payload(), close.get_termination_ack());
    let Some(Action::Online(v4)) = session.action() else { panic!("expected IPv4") };
    assert_eq!(v4.network.client_ip, CLIENT);
    assert_eq!(v4.network.ipv6cp_client_id, None);
    assert!(sent(&mut session).is_echo_request());

    let reopen = PointToPoint::get_ipv6cp_request(vec![2; 8], 13);
    session.input(&reopen, now).unwrap();
    let local = sent(&mut session);
    assert!(local.is_ipv6cp() && local.is_request());
    assert_ne!(local.id, v6.id);
    assert_eq!(sent(&mut session).convert_to_payload(), reopen.gen_ack());
    assert!(session.action().is_none());
    session.input(&packet(local.gen_ack()), now).unwrap();
    assert!(matches!(session.action(), Some(Action::Down)));
    let Some(Action::Online(dual)) = session.action() else { panic!("expected dual stack") };
    assert_eq!(dual.network.client_ip, CLIENT);
    assert_eq!(dual.network.ipv6cp_server_id, Some([2; 8]));
}

#[test]
fn ipcp_dns_requires_exact_ack_and_survives_partial_naks() {
    let now = Instant::now();
    let (mut net, mut requests) = Network::start(1200, 1, now);
    let req = packet(requests.remove(0));
    assert_eq!(req.payload, [3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0, 131, 6, 0, 0, 0, 0]);
    let peer = PointToPoint::get_ipcp_request_only_client_ip(77, SERVER);
    assert_eq!(net.input(&peer, now).unwrap(), [peer.gen_ack()]);
    for malformed in [
        vec![3, 6, 10, 0, 0, 1, 129, 5, 1, 2, 3],
        vec![129, 6, 192, 0, 2, 53, 129, 6, 192, 0, 2, 54],
        vec![131, 6, 192, 0, 2, 54, 129, 6, 192, 0, 2, 53],
    ] {
        assert!(net.input(&packet(req.gen_nak(malformed)), now).unwrap().is_empty());
    }
    let nak = packet(req.gen_nak(vec![3, 6, 10, 0, 0, 1, 129, 6, 192, 0, 2, 53]));
    let adjusted = packet(net.input(&nak, now).unwrap().remove(0));
    let next = packet(adjusted.gen_nak(vec![131, 6, 192, 0, 2, 54]));
    let final_req = packet(net.input(&next, now).unwrap().remove(0));
    assert_eq!(
        final_req.payload,
        [3, 6, 10, 0, 0, 1, 129, 6, 192, 0, 2, 53, 131, 6, 192, 0, 2, 54]
    );
    net.input(&packet(adjusted.gen_ack()), now).unwrap();
    let mut bad_ack = packet(final_req.gen_ack());
    bad_ack.payload[17] = 99;
    net.input(&bad_ack, now).unwrap();
    assert!(net.result(false).is_none());
    net.input(&packet(final_req.gen_ack()), now).unwrap();
    let result = net.result(false).unwrap();
    assert_eq!(result.client_ip, CLIENT);
    assert_eq!(result.primary_dns, Some([192, 0, 2, 53].into()));
    assert_eq!(result.secondary_dns, Some([192, 0, 2, 54].into()));
}

#[test]
fn ipcp_dns_rejection_preserves_ip_and_remaining_options() {
    let now = Instant::now();
    for (reject, remaining, primary, secondary) in [
        (6..12, vec![131, 6, 192, 0, 2, 54], None, Some([192, 0, 2, 54].into())),
        (12..18, vec![129, 6, 192, 0, 2, 53], Some([192, 0, 2, 53].into()), None),
        (6..18, vec![], None, None),
    ] {
        let (mut net, mut requests) = Network::start(1200, 1, now);
        let req = packet(requests.remove(0));
        let refused = packet(req.gen_reject(req.payload[reject].to_vec()));
        let reduced = packet(net.input(&refused, now).unwrap().remove(0));
        assert_ne!(req.id, reduced.id);
        assert_eq!(reduced.payload.len(), 6 + remaining.len());
        let mut options = vec![3, 6, 10, 0, 0, 1];
        options.extend(remaining);
        let nak = packet(reduced.gen_nak(options.clone()));
        let assigned = packet(net.input(&nak, now).unwrap().remove(0));
        assert_eq!(assigned.payload, options);
        net.input(&packet(assigned.gen_ack()), now).unwrap();
        net.input(&PointToPoint::get_ipcp_request_only_client_ip(7, SERVER), now).unwrap();
        let config = net.result(false).unwrap();
        assert_eq!(config.client_ip, CLIENT);
        assert_eq!((config.primary_dns, config.secondary_dns), (primary, secondary));
    }
}

#[test]
fn ipcp_silent_peer_gets_an_address_only_retry() {
    let now = Instant::now();
    let (mut net, mut requests) = Network::start(1200, 1, now);
    let original = packet(requests.remove(0));
    for _ in 0..10 {
        let retry = packet(net.timeout(net.deadline().unwrap()).unwrap().remove(0));
        if retry.payload.len() == 6 {
            assert_ne!(retry.id, original.id);
            assert_eq!(retry.payload, [3, 6, 0, 0, 0, 0]);
            return;
        }
    }
    panic!("no IPCP fallback");
}

#[test]
fn ipcp_zero_dns_is_not_published() {
    let now = Instant::now();
    let (mut net, mut requests) = Network::start(1200, 1, now);
    let initial = packet(requests.remove(0));
    let nak = packet(initial.gen_nak(vec![3, 6, 10, 0, 0, 1, 129, 6, 0, 0, 0, 0]));
    let next = packet(net.input(&nak, now).unwrap().remove(0));
    assert_eq!(next.payload, [3, 6, 10, 0, 0, 1, 131, 6, 0, 0, 0, 0]);
    net.input(&packet(next.gen_ack()), now).unwrap();
    net.input(&PointToPoint::get_ipcp_request_only_client_ip(7, SERVER), now).unwrap();
    let config = net.result(false).unwrap();
    assert_eq!((config.primary_dns, config.secondary_dns), (None, None));
}

#[test]
fn ipcp_repeated_dns_naks_fall_back_without_losing_assigned_ip() {
    let now = Instant::now();
    let (mut net, mut requests) = Network::start(1200, 1, now);
    let original = packet(requests.remove(0));
    let assign = packet(original.gen_nak(vec![3, 6, 10, 0, 0, 1]));
    let mut req = packet(net.input(&assign, now).unwrap().remove(0));
    for _ in 0..super::super::super::MAX_NAK_LOOPS {
        let nak = packet(req.gen_nak(vec![129, 6, 192, 0, 2, 53]));
        req = packet(net.input(&nak, now).unwrap().remove(0));
    }
    assert_eq!(req.payload, [3, 6, 10, 0, 0, 1]);
    net.input(&packet(req.gen_ack()), now).unwrap();
    net.input(&PointToPoint::get_ipcp_request_only_client_ip(7, SERVER), now).unwrap();
    let config = net.result(false).unwrap();
    assert_eq!(config.client_ip, CLIENT);
    assert_eq!((config.primary_dns, config.secondary_dns), (None, None));
}
