use super::*;
use landscape_common::net::MacAddr;
use std::net::Ipv4Addr;

fn packet(bytes: Vec<u8>) -> PointToPoint {
    PointToPoint::new(&bytes).unwrap()
}

fn peer(id: u8) -> PointToPoint {
    packet(PointToPoint::request_mru_with_auth(id, 1492, 42, 0xc023))
}

fn start(now: Instant) -> (ControlFsm<Lcp>, PointToPoint) {
    let (fsm, req) =
        ControlFsm::start(Lcp { previous: None }, Local { mru: 1492, magic: 7 }, 255, now);
    (fsm, packet(req))
}

#[test]
fn only_exact_ack_of_outstanding_request_opens_lcp() {
    let now = Instant::now();
    let (mut fsm, req) = start(now);
    let request = peer(2);
    for _ in 0..2 {
        assert_eq!(fsm.input(&request, now).unwrap(), Some(request.gen_ack()));
    }
    let ack = packet(req.gen_ack());
    let mut stale = ack.clone();
    stale.id = 0;
    let mut reordered = ack.clone();
    reordered.payload.rotate_left(4);
    let mut altered = ack.clone();
    altered.payload[3] -= 1;
    for invalid in [stale, reordered, altered] {
        fsm.input(&invalid, now).unwrap();
        assert!(fsm.opened().is_none());
    }
    let retry = fsm.timeout(now + RETRY).unwrap().unwrap();
    assert_eq!(retry, req.convert_to_payload());
    fsm.input(&ack, now + RETRY).unwrap();
    assert!(fsm.opened().is_some());
    assert!(fsm.deadline().is_none());
}

#[test]
fn ack_received_timeout_starts_new_exchange_and_ignores_old_ack() {
    let now = Instant::now();
    let (mut fsm, req) = start(now);
    let ack = packet(req.gen_ack());
    fsm.input(&ack, now).unwrap();
    let now = now + RETRY;
    let retry = packet(fsm.timeout(now).unwrap().unwrap());
    assert_eq!(retry.id, 0);
    fsm.input(&peer(1), now).unwrap();
    fsm.input(&ack, now).unwrap();
    assert!(fsm.opened().is_none());
    fsm.input(&packet(retry.gen_ack()), now).unwrap();
    assert!(fsm.opened().is_some());
}

#[test]
fn nak_changes_only_requested_option_and_supersedes_id() {
    let now = Instant::now();
    let (mut fsm, req) = start(now);
    let nak = packet(req.gen_nak(vec![1, 4, 5, 120]));
    let next = packet(fsm.input(&nak, now).unwrap().unwrap());
    assert_eq!(next.payload, packet(PointToPoint::request_mru(0, 1400, 7)).payload);
    assert_ne!(req.id, next.id);
    assert!(fsm.input(&nak, now).unwrap().is_none());
    fsm.input(&packet(next.gen_ack()), now).unwrap();
    fsm.input(&peer(2), now).unwrap();
    assert_eq!(fsm.opened().unwrap().0.mru, 1400);
}

#[test]
fn reject_must_be_an_exact_ordered_subset() {
    let now = Instant::now();
    let (mut fsm, req) = start(now);
    let mut reordered = req.payload.clone();
    reordered.rotate_left(4);
    for invalid in [vec![], vec![1, 4, 5, 120], reordered, vec![5, 6, 1]] {
        assert!(fsm.input(&packet(req.gen_reject(invalid)), now).unwrap().is_none());
    }
    let reject = packet(req.gen_reject(req.payload[4..].to_vec()));
    let next = packet(fsm.input(&reject, now).unwrap().unwrap());
    assert_eq!(next.payload, req.payload[..4]);
    assert!(matches!(
        fsm.input(&packet(next.gen_reject(next.payload.clone())), now),
        Err(PppoeError::LcpConfigRejected)
    ));
}

fn config() -> PPPoEClientConfig {
    PPPoEClientConfig::new(
        uuid::Uuid::nil(),
        1,
        "eth0".into(),
        MacAddr::new(2, 3, 4, 5, 6, 7),
        "user".into(),
        "test".into(),
        1492,
        None,
    )
}

fn sent(session: &mut PppSession<'_>) -> PointToPoint {
    let Some(Action::Send(bytes)) = session.action() else { panic!("expected outgoing packet") };
    packet(bytes)
}

fn open<'a>(config: &'a PPPoEClientConfig, now: Instant) -> (PppSession<'a>, PointToPoint) {
    let mut session = PppSession::start(config, 7, now);
    let req = sent(&mut session);
    session.input(&packet(req.gen_ack()), now).unwrap();
    session.input(&peer(1), now).unwrap();
    assert!(sent(&mut session).is_ack());
    assert!(matches!(session.action(), Some(Action::LcpUp(_))));
    let pap = sent(&mut session);
    assert!(pap.is_pap_auth());
    assert!(sent(&mut session).is_echo_request());
    (session, pap)
}

#[test]
fn malformed_request_does_not_drop_an_open_link() {
    let now = Instant::now();
    let cfg = config();
    let (mut session, _) = open(&cfg, now);
    for tail in [vec![5], vec![5, 0], vec![5, 1], vec![5, 6, 0]] {
        let mut bad = peer(2);
        bad.length += tail.len() as u16;
        bad.payload.extend(tail);
        session.input(&bad, now).unwrap();
        assert!(session.is_open());
        assert!(session.action().is_none());
    }
}

#[test]
fn echo_traffic_does_not_defer_authentication_timeout() {
    let mut now = Instant::now();
    let cfg = config();
    let (mut session, _) = open(&cfg, now);
    for id in 0..=MAX_AUTH_RETRIES {
        let echo = packet(PointToPoint::gen_echo_request_with_magic(id, 42));
        now += RETRY;
        session.input(&echo, now - Duration::from_millis(1)).unwrap();
        assert!(sent(&mut session).is_echo_reply());
        assert_eq!(session.deadline(), now);
        if id == MAX_AUTH_RETRIES {
            assert!(matches!(session.timeout(now), Err(PppoeError::AuthFailed(_))));
        } else {
            session.timeout(now).unwrap();
            assert!(sent(&mut session).is_pap_auth());
        }
    }
}

#[test]
fn restart_during_ncp_discards_old_auth_and_address_state() {
    let now = Instant::now();
    let cfg = config();
    let (mut session, pap) = open(&cfg, now);
    let old_ack = packet(pap.gen_ack());
    session.input(&old_ack, now).unwrap();
    let ip = sent(&mut session);
    assert!(sent(&mut session).is_ipv6cp());
    let old_nak = packet(ip.gen_nak(vec![3, 6, 10, 0, 0, 1]));
    session.input(&peer(2), now).unwrap();
    assert!(matches!(session.action(), Some(Action::Down)));
    let req = sent(&mut session);
    assert!(sent(&mut session).is_ack());
    session.input(&packet(req.gen_ack()), now).unwrap();
    assert!(matches!(session.action(), Some(Action::LcpUp(_))));
    let pap = sent(&mut session);
    assert!(sent(&mut session).is_echo_request());
    session.input(&old_ack, now).unwrap();
    assert!(session.action().is_none());
    session.input(&packet(pap.gen_ack()), now).unwrap();
    let new_ip = sent(&mut session);
    assert_ne!(new_ip.id, ip.id);
    assert!(sent(&mut session).is_ipv6cp());
    session.input(&old_nak, now).unwrap();
    assert!(session.action().is_none());
}

#[test]
fn repeated_restarts_before_online_are_bounded() {
    let now = Instant::now();
    let cfg = config();
    let (mut session, _) = open(&cfg, now);
    for id in 1..=MAX_RESTARTS {
        session.input(&peer(id), now).unwrap();
        assert!(matches!(session.action(), Some(Action::Down)));
        let request = sent(&mut session);
        assert!(sent(&mut session).is_ack());
        session.input(&packet(request.gen_ack()), now).unwrap();
        assert!(session.is_open());
        while session.action().is_some() {}
    }
    assert!(matches!(session.input(&peer(99), now), Err(PppoeError::RenegotiationLimit)));
}

#[test]
fn ipcp_reject_does_not_commit_partial_peer_address_and_v6_can_time_out() {
    let now = Instant::now();
    let (mut net, mut requests) = Network::start(1492, 1, now);
    let ip = requests.remove(0);
    let nak = packet(packet(ip).gen_nak(vec![3, 6, 10, 0, 0, 100]));
    let adjusted = packet(net.input(&nak, now).unwrap().remove(0));
    net.input(&packet(adjusted.gen_ack()), now).unwrap();
    let peer = PointToPoint::get_ipcp_request_only_client_ip(7, Ipv4Addr::new(10, 0, 0, 1));
    // The peer changes an already agreed request while IPv6CP is pending.
    net.input(&peer, now).unwrap();
    let mut mixed = peer.clone();
    mixed.payload.extend([99, 2]);
    mixed.length += 2;
    assert_eq!(net.input(&mixed, now).unwrap().pop(), Some(mixed.gen_reject(vec![99, 2])));
    let retry = net.timeout(now + RETRY).unwrap();
    assert_eq!(retry.len(), 2);
    net.input(&packet(packet(retry[0].clone()).gen_ack()), now + RETRY).unwrap();
    net.input(&peer, now + RETRY).unwrap();
    while let Some(deadline) = net.deadline() {
        for frame in net.timeout(deadline).unwrap() {
            assert!(packet(frame).is_ipv6cp());
        }
    }
    let result = net.result(false).unwrap();
    assert_eq!(result.client_ip.octets(), [10, 0, 0, 100]);
    assert_eq!(result.server_ip.octets(), [10, 0, 0, 1]);
    assert_eq!(result.ipv6cp_client_id, None);
}

mod session;
