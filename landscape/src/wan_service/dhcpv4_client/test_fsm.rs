use landscape_common::net::MacAddr;
use landscape_common::net_proto::dhcp::{
    Dhcpv4Message, Dhcpv4MessageType as MessageType, Dhcpv4OpCode, Dhcpv4Option as DhcpOption,
    Dhcpv4OptionCode as OptionCode, Dhcpv4Options,
};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::Instant;

use super::fsm::{DhcpState, Dhcpv4Fsm, FsmAction, FsmEvent, LeaseContext, get_renew_times};

pub(crate) const TEST_MAC: MacAddr = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x01);
pub(crate) const OFFER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
pub(crate) const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn new_fsm() -> Dhcpv4Fsm {
    Dhcpv4Fsm::new(TEST_MAC, "test-host".to_string())
}

fn current_xid(fsm: &Dhcpv4Fsm) -> u32 {
    match &fsm.state {
        DhcpState::Discovering { xid, .. } | DhcpState::Requesting { xid, .. } => *xid,
        DhcpState::Bound { lease }
        | DhcpState::Renewing { lease }
        | DhcpState::Rebind { lease } => lease.xid,
    }
}

pub(crate) fn server_msg(msg_type: MessageType, xid: u32) -> Dhcpv4Message {
    let mut msg = Dhcpv4Message::default();
    msg.set_opcode(Dhcpv4OpCode::BootReply);
    msg.set_xid(xid);
    msg.opts_mut().insert(DhcpOption::MessageType(msg_type));
    msg
}

pub(crate) fn ack_msg(xid: u32, yiaddr: Ipv4Addr, lease_secs: u32) -> Dhcpv4Message {
    let mut msg = server_msg(MessageType::Ack, xid);
    msg.set_yiaddr(yiaddr);
    msg.set_siaddr(SERVER_IP);
    msg.opts_mut().insert(DhcpOption::AddressLeaseTime(lease_secs));
    msg.opts_mut().insert(DhcpOption::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)));
    msg
}

fn requesting_fsm() -> (Dhcpv4Fsm, u32) {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);
    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    fsm.on_event(FsmEvent::Recv(offer));
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Request));
    fsm.on_sent();
    (fsm, xid)
}

fn bound_fsm(renew: u64, rebind: u64, lease: u64) -> Dhcpv4Fsm {
    let now = Instant::now();
    let mut fsm = new_fsm();
    fsm.state = DhcpState::Bound {
        lease: LeaseContext {
            xid: 7,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: OFFER_IP,
            siaddr: SERVER_IP,
            options: Dhcpv4Options::default(),
            renew_at: now + Duration::from_secs(renew),
            rebind_at: now + Duration::from_secs(rebind),
            lease_at: now + Duration::from_secs(lease),
        },
    };
    fsm
}

fn sends(actions: &[FsmAction]) -> Vec<(&Dhcpv4Message, Ipv4Addr)> {
    actions
        .iter()
        .filter_map(|a| match a {
            FsmAction::Send { msg, dest } => Some((msg, *dest)),
            _ => None,
        })
        .collect()
}

fn timers(actions: &[FsmAction]) -> Vec<Duration> {
    actions
        .iter()
        .filter_map(|a| match a {
            FsmAction::ScheduleTimer(at) => Some(at.saturating_duration_since(Instant::now())),
            _ => None,
        })
        .collect()
}

fn bind_lease(actions: &[FsmAction]) -> Option<&super::fsm::LeaseParams> {
    actions.iter().find_map(|a| match a {
        FsmAction::BindLease(p) => Some(p),
        _ => None,
    })
}

pub(crate) fn msg_type_of(msg: &Dhcpv4Message) -> Option<MessageType> {
    match msg.opts().get(OptionCode::MessageType) {
        Some(DhcpOption::MessageType(t)) => Some(*t),
        _ => None,
    }
}

fn lease_opts(lease: u32, t1: Option<u32>, t2: Option<u32>) -> Dhcpv4Options {
    let mut options = Dhcpv4Options::default();
    options.insert(DhcpOption::AddressLeaseTime(lease));
    if let Some(t1) = t1 {
        options.insert(DhcpOption::Renewal(t1));
    }
    if let Some(t2) = t2 {
        options.insert(DhcpOption::Rebinding(t2));
    }
    options
}

#[test]
fn malformed_lease_options_fall_back_to_rfc_defaults() {
    assert!(get_renew_times(&Dhcpv4Options::default()).is_none());
    assert!(get_renew_times(&lease_opts(0, None, None)).is_none());
    let defaults =
        (Duration::from_secs(50), Duration::from_millis(87_500), Duration::from_secs(100));
    assert_eq!(get_renew_times(&lease_opts(100, None, None)), Some(defaults));
    for (t1, t2) in [(0, 10), (20, 0), (90, 80), (99, 99), (10, 100), (120, 200)] {
        assert_eq!(get_renew_times(&lease_opts(100, Some(t1), Some(t2))), Some(defaults));
    }
    assert_eq!(
        get_renew_times(&lease_opts(100, Some(10), Some(20))).unwrap(),
        (Duration::from_secs(10), Duration::from_secs(20), Duration::from_secs(100))
    );
    assert_eq!(
        get_renew_times(&lease_opts(u32::MAX, Some(1), Some(2))).unwrap(),
        (Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(u32::MAX.into()))
    );
}

#[tokio::test(start_paused = true)]
async fn zero_lease_offer_and_ack_are_ignored() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);
    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    offer.opts_mut().insert(DhcpOption::AddressLeaseTime(0));
    assert!(fsm.on_event(FsmEvent::Recv(offer)).is_empty());
    assert!(matches!(fsm.state, DhcpState::Discovering { .. }));

    let (mut fsm, xid) = requesting_fsm();
    assert!(fsm.on_event(FsmEvent::Recv(ack_msg(xid, OFFER_IP, 0))).is_empty());
    assert!(matches!(fsm.state, DhcpState::Requesting { .. }));
}

#[tokio::test(start_paused = true)]
async fn discover_round_waits_then_backoff() {
    let mut fsm = new_fsm();
    let first_xid = current_xid(&fsm);

    // RFC 2131 §4.1: retransmission waits double from 4s and every value is
    // randomized by a uniform -1..=+1 jitter.
    for (n, base) in [(1u64, 4u64), (2, 8), (3, 16), (4, 32)] {
        let actions = fsm.on_event(FsmEvent::TimerFired);
        assert_eq!(sends(&actions).len(), 1, "one discover per timer fire");
        assert_eq!(sends(&actions)[0].1, Ipv4Addr::BROADCAST);
        assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Discover));
        assert!(sends(&actions)[0].0.flags().broadcast());
        assert!(sends(&actions)[0].0.opts().get(OptionCode::RequestedIpAddress).is_none());
        let wait = timers(&actions)[0].as_secs();
        assert!(
            (base - 1..=base + 1).contains(&wait),
            "attempt {n} wait {wait}s outside {}-{}s",
            base - 1,
            base + 1
        );
        assert_eq!(fsm.attempts, n);
    }

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert!(sends(&actions).is_empty(), "no discover on backoff fire");
    assert_eq!(timers(&actions), vec![Duration::from_secs(4)]);
    assert_eq!(fsm.connect_failure_count, 1);
    let backoff_xid = current_xid(&fsm);
    assert_ne!(backoff_xid, first_xid);

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions).len(), 1);
    let wait = timers(&actions)[0].as_secs();
    assert!((3..=5).contains(&wait), "post-backoff wait {wait}s outside 3-5s");

    for _ in 0..3 {
        fsm.on_event(FsmEvent::TimerFired);
    }
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(
        timers(&actions),
        vec![Duration::from_secs(8)],
        "second round failure doubles backoff"
    );
}

#[tokio::test(start_paused = true)]
async fn discover_backoff_caps_at_ten_minutes() {
    let mut fsm = new_fsm();
    let mut last_backoff = Duration::ZERO;
    for _ in 0..40 {
        for _ in 0..4 {
            fsm.on_event(FsmEvent::TimerFired);
        }
        let actions = fsm.on_event(FsmEvent::TimerFired);
        last_backoff = timers(&actions)[0];
    }
    assert_eq!(last_backoff, Duration::from_secs(600));
    assert_eq!(fsm.connect_failure_count, 40);
}

#[tokio::test(start_paused = true)]
async fn discover_with_requested_ip_toggles_broadcast_after_two_attempts() {
    let mut fsm = new_fsm();
    fsm.state = DhcpState::init(Some(OFFER_IP));

    for (n, expect_broadcast) in [(1u64, true), (2, true), (3, false), (4, false)] {
        let actions = fsm.on_event(FsmEvent::TimerFired);
        assert_eq!(fsm.attempts, n);
        let (msg, dest) = sends(&actions)[0];
        assert_eq!(dest, Ipv4Addr::BROADCAST);
        assert_eq!(msg_type_of(msg), Some(MessageType::Discover));
        assert_eq!(
            msg.flags().broadcast(),
            expect_broadcast,
            "attempt {n} broadcast flag must follow use_broadcast"
        );
        // RFC 2131 Table 5: a DISCOVER with a requested address carries it in
        // the option, never in ciaddr.
        assert_eq!(msg.ciaddr(), Ipv4Addr::UNSPECIFIED);
        assert!(matches!(
            msg.opts().get(OptionCode::RequestedIpAddress),
            Some(DhcpOption::RequestedIpAddress(ip)) if *ip == OFFER_IP
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn offer_request_ack_binds_lease() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    let actions = fsm.on_event(FsmEvent::Recv(offer));
    assert_eq!(timers(&actions), vec![Duration::ZERO]);
    assert!(matches!(&fsm.state, DhcpState::Requesting { .. }));

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions).len(), 1);
    assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Request));
    let wait = timers(&actions)[0].as_secs();
    assert!((3..=5).contains(&wait), "request retransmit wait {wait}s outside 3-5s");
    fsm.on_sent();

    let actions = fsm.on_event(FsmEvent::Recv(ack_msg(xid, OFFER_IP, 100)));
    let params = bind_lease(&actions).expect("ack must bind lease");
    assert_eq!(params.yiaddr, OFFER_IP);
    assert_eq!(params.prefix, 24);
    assert_eq!(params.renew_time, 50);
    assert_eq!(params.lease_time, 100);
    assert_eq!(timers(&actions), vec![Duration::from_secs(50)]);
    assert_eq!(fsm.leased_ip(), Some(OFFER_IP));
    assert!(matches!(&fsm.state, DhcpState::Bound { .. }));
    assert_eq!(fsm.connect_failure_count, 0);
}

#[tokio::test(start_paused = true)]
async fn ack_with_mismatched_yiaddr_ignored() {
    let (mut fsm, xid) = requesting_fsm();

    let actions = fsm.on_event(FsmEvent::Recv(ack_msg(xid, Ipv4Addr::new(192, 0, 2, 99), 100)));
    assert!(actions.is_empty());
    assert!(matches!(&fsm.state, DhcpState::Requesting { .. }));
}

#[tokio::test(start_paused = true)]
async fn nak_restarts_discover_immediately() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    fsm.on_event(FsmEvent::Recv(offer));

    let actions = fsm.on_event(FsmEvent::Recv(server_msg(MessageType::Nak, xid)));
    assert!(sends(&actions).is_empty());
    assert_eq!(timers(&actions), vec![Duration::ZERO]);
    assert!(!actions.iter().any(|a| matches!(a, FsmAction::ReleaseLease)));
    assert_ne!(current_xid(&fsm), xid);

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions).len(), 1);
    assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Discover));
}

#[tokio::test(start_paused = true)]
async fn requesting_attempts_exhausted_restarts_discover_with_single_send() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    fsm.on_event(FsmEvent::Recv(offer));

    for _ in 0..3 {
        let actions = fsm.on_event(FsmEvent::TimerFired);
        assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Request));
    }

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions).len(), 1, "delegation must issue exactly one send");
    assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Discover));
    assert!(matches!(&fsm.state, DhcpState::Discovering { .. }));
}

#[tokio::test(start_paused = true)]
async fn t1_transitions_to_renewing_with_unicast_dest() {
    let mut fsm = bound_fsm(50, 87, 100);
    tokio::time::advance(Duration::from_secs(50)).await;

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions).len(), 1);
    assert_eq!(sends(&actions)[0].1, SERVER_IP);
    assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Request));
    assert_eq!(timers(&actions), vec![Duration::from_secs(37)]);
    assert_eq!(fsm.leased_ip(), Some(OFFER_IP));

    match &fsm.state {
        DhcpState::Renewing { lease } => {
            assert_eq!(lease.ciaddr, OFFER_IP);
            assert_eq!(lease.yiaddr, Ipv4Addr::UNSPECIFIED);
            assert_ne!(lease.xid, 7);
        }
        other => panic!("expected Renewing, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn renew_retransmit_waits_half_of_remaining_time_until_t2() {
    let mut fsm = bound_fsm(3600, 7560, 8640);
    tokio::time::advance(Duration::from_secs(3600)).await;

    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(timers(&actions), vec![Duration::from_secs(1980)]);
}

fn assert_expired(fsm: &Dhcpv4Fsm, actions: &[FsmAction]) {
    assert!(matches!(
        actions,
        [FsmAction::ReleaseLease, FsmAction::Send { msg, dest }, FsmAction::ScheduleTimer(at)]
            if msg_type_of(msg) == Some(MessageType::Discover)
                && msg.ciaddr().is_unspecified() && *dest == Ipv4Addr::BROADCAST
                && *at > Instant::now()
    ));
    assert!(matches!(fsm.state, DhcpState::Discovering { .. }));
    assert_eq!(fsm.leased_ip(), None);
}

#[tokio::test(start_paused = true)]
async fn delayed_ack_uses_original_request_for_lifetimes_and_expiry() {
    let (mut fsm, xid) = requesting_fsm();
    let start = Instant::now();
    tokio::time::advance(Duration::from_secs(4)).await;
    // A same-xid retransmission must not move the start of the lease.
    fsm.on_event(FsmEvent::TimerFired);
    fsm.on_sent();
    let bound = fsm.on_event(FsmEvent::Recv(ack_msg(xid, OFFER_IP, 10)));
    let params = bind_lease(&bound).unwrap();
    assert_eq!((params.renew_time, params.lease_time), (1, 6));
    assert_eq!(timers(&bound), [Duration::from_secs(1)]);

    tokio::time::advance(timers(&bound)[0]).await;
    let renew = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&renew)[0].1, SERVER_IP);
    assert_eq!(timers(&renew), [Duration::from_millis(3750)]);
    tokio::time::advance(timers(&renew)[0]).await;
    let rebind = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&rebind)[0].1, Ipv4Addr::BROADCAST);
    assert_eq!(timers(&rebind), [Duration::from_millis(1250)]);
    tokio::time::advance(timers(&rebind)[0]).await;
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    let expired = fsm.on_event(FsmEvent::TimerFired);
    assert_expired(&fsm, &expired);
}

#[tokio::test(start_paused = true)]
async fn ack_requires_a_sent_request_and_an_unexpired_grant() {
    let (mut fsm, xid) = requesting_fsm();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(fsm.on_event(FsmEvent::Recv(ack_msg(xid, OFFER_IP, 1))).is_empty());
    assert!(matches!(fsm.state, DhcpState::Requesting { .. }));
    assert_eq!(fsm.leased_ip(), None);

    let mut fsm = bound_fsm(10, 20, 30);
    tokio::time::advance(Duration::from_secs(10)).await;
    fsm.on_event(FsmEvent::TimerFired);
    let ack = ack_msg(current_xid(&fsm), OFFER_IP, 2);
    assert!(fsm.on_event(FsmEvent::Recv(ack.clone())).is_empty());
    fsm.on_sent();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(fsm.on_event(FsmEvent::Recv(ack)).is_empty());
    assert!(matches!(fsm.state, DhcpState::Renewing { .. }));

    tokio::time::advance(Duration::from_secs(8)).await;
    fsm.on_event(FsmEvent::TimerFired);
    let ack = ack_msg(current_xid(&fsm), OFFER_IP, 100);
    // Rebind gets a fresh xid and cannot use Renew's transmission time.
    assert!(fsm.on_event(FsmEvent::Recv(ack.clone())).is_empty());
    fsm.on_sent();
    tokio::time::advance(Duration::from_secs(3)).await;
    let bound = fsm.on_event(FsmEvent::Recv(ack));
    assert_eq!(bind_lease(&bound).unwrap().lease_time, 97);
    assert_eq!(timers(&bound), [Duration::from_secs(47)]);
}

#[tokio::test(start_paused = true)]
async fn short_leases_rebind_and_expire_at_exact_deadlines() {
    for (lease, t1_ms, t2_ms) in
        [(1, 500, 875), (2, 1000, 1750), (60, 30_000, 52_500), (100, 50_000, 87_500)]
    {
        let (mut fsm, xid) = requesting_fsm();
        let t1 = Duration::from_millis(t1_ms);
        let t2 = Duration::from_millis(t2_ms);
        let mut ack = ack_msg(xid, OFFER_IP, lease);
        if lease == 100 {
            ack.opts_mut().insert(DhcpOption::Renewal(120));
            ack.opts_mut().insert(DhcpOption::Rebinding(200));
        }
        let start = Instant::now();
        let bound = fsm.on_event(FsmEvent::Recv(ack));
        assert_eq!(bind_lease(&bound).unwrap().lease_time, u64::from(lease));
        assert_eq!(timers(&bound), [t1]);

        tokio::time::advance(timers(&bound)[0]).await;
        let renew = fsm.on_event(FsmEvent::TimerFired);
        assert!(matches!(fsm.state, DhcpState::Renewing { .. }));
        assert_eq!(sends(&renew)[0].1, SERVER_IP);
        assert_eq!(timers(&renew), [t2 - t1]);

        tokio::time::advance(timers(&renew)[0]).await;
        assert_eq!(start.elapsed(), t2);
        let rebind = fsm.on_event(FsmEvent::TimerFired);
        assert!(matches!(fsm.state, DhcpState::Rebind { .. }));
        assert_eq!(fsm.leased_ip(), Some(OFFER_IP));
        assert_eq!(sends(&rebind).len(), 1);
        assert_eq!(sends(&rebind)[0].1, Ipv4Addr::BROADCAST);
        assert_eq!(timers(&rebind), [Duration::from_secs(u64::from(lease)) - t2]);

        tokio::time::advance(timers(&rebind)[0]).await;
        assert_eq!(start.elapsed(), Duration::from_secs(lease.into()));
        let expired = fsm.on_event(FsmEvent::TimerFired);
        assert_expired(&fsm, &expired);
    }
}

#[tokio::test(start_paused = true)]
async fn long_leases_keep_halving_until_the_retry_floor_in_both_phases() {
    for (lease, renew_count, rebind_count) in [(3600, 6, 4), (86400, 11, 9)] {
        let (t1, t2) = (lease / 2, lease * 7 / 8);
        let mut fsm = bound_fsm(t1, t2, lease);
        let start = Instant::now();
        tokio::time::advance(Duration::from_secs(t1)).await;
        for (until, dest, count) in
            [(t2, SERVER_IP, renew_count), (lease, Ipv4Addr::BROADCAST, rebind_count)]
        {
            let end = start + Duration::from_secs(until);
            for _ in 0..count {
                let remaining = end - Instant::now();
                let actions = fsm.on_event(FsmEvent::TimerFired);
                assert_eq!(sends(&actions).len(), 1);
                assert_eq!(sends(&actions)[0].1, dest);
                assert_eq!(msg_type_of(sends(&actions)[0].0), Some(MessageType::Request));
                let wait = timers(&actions)[0];
                assert!(!wait.is_zero() && wait <= remaining);
                if remaining >= Duration::from_secs(120) {
                    assert_eq!(wait, remaining / 2);
                } else {
                    assert_eq!(wait, remaining.min(Duration::from_secs(60)));
                }
                tokio::time::advance(wait).await;
            }
            assert_eq!(Instant::now(), end);
        }
        let expired = fsm.on_event(FsmEvent::TimerFired);
        assert_expired(&fsm, &expired);
    }
}

#[tokio::test(start_paused = true)]
async fn rebind_request_omits_server_identifier() {
    let mut fsm = bound_fsm(50, 80, 200);
    if let DhcpState::Bound { lease } = &mut fsm.state {
        lease.options.insert(DhcpOption::ServerIdentifier(SERVER_IP));
    }
    tokio::time::advance(Duration::from_secs(50)).await;
    fsm.on_event(FsmEvent::TimerFired);

    tokio::time::advance(Duration::from_secs(30)).await;
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert!(matches!(&fsm.state, DhcpState::Rebind { .. }));
    assert_eq!(sends(&actions).len(), 1);
    let (msg, dest) = sends(&actions)[0];
    assert_eq!(dest, Ipv4Addr::BROADCAST);
    assert!(msg.opts().get(OptionCode::ServerIdentifier).is_none());
    assert_eq!(msg.ciaddr(), OFFER_IP);
    assert_eq!(msg_type_of(msg), Some(MessageType::Request));
    // RFC 2131 §4.3.2 only mandates the IP destination be broadcast (asserted
    // above); §4.1 says a client that can receive unicast datagrams (i.e. holds
    // an address in REBINDING) SHOULD clear the BROADCAST flag.
    assert!(!msg.flags().broadcast(), "REBINDING request must clear the BROADCAST flag");
}

#[tokio::test(start_paused = true)]
async fn requesting_falls_back_to_siaddr_as_server_identifier() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    offer.set_siaddr(SERVER_IP);
    fsm.on_event(FsmEvent::Recv(offer));

    let actions = fsm.on_event(FsmEvent::TimerFired);
    let (msg, _) = sends(&actions)[0];
    assert!(matches!(
        msg.opts().get(OptionCode::ServerIdentifier),
        Some(DhcpOption::ServerIdentifier(ip)) if *ip == SERVER_IP
    ));
}

#[tokio::test(start_paused = true)]
async fn requesting_ignores_hostile_offer_ciaddr() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    offer.set_ciaddr(Ipv4Addr::new(192, 0, 2, 123));
    fsm.on_event(FsmEvent::Recv(offer));

    // RFC 2131 §4.3.2: the SELECTING request sends ciaddr = 0 and the offered
    // address in the option, even if the OFFER carried a nonzero ciaddr.
    let actions = fsm.on_event(FsmEvent::TimerFired);
    let (msg, _) = sends(&actions)[0];
    assert_eq!(msg.ciaddr(), Ipv4Addr::UNSPECIFIED);
    assert!(msg.flags().broadcast());
    assert!(matches!(
        msg.opts().get(OptionCode::RequestedIpAddress),
        Some(DhcpOption::RequestedIpAddress(ip)) if *ip == OFFER_IP
    ));
}

#[tokio::test(start_paused = true)]
async fn requesting_preserves_offer_server_identifier() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    offer.set_siaddr(Ipv4Addr::new(192, 0, 2, 250));
    offer.opts_mut().insert(DhcpOption::ServerIdentifier(SERVER_IP));
    fsm.on_event(FsmEvent::Recv(offer));

    let actions = fsm.on_event(FsmEvent::TimerFired);
    let (msg, _) = sends(&actions)[0];
    assert!(matches!(
        msg.opts().get(OptionCode::ServerIdentifier),
        Some(DhcpOption::ServerIdentifier(ip)) if *ip == SERVER_IP
    ));
}

#[tokio::test(start_paused = true)]
async fn renew_ack_accepts_any_yiaddr() {
    let mut fsm = bound_fsm(50, 87, 100);
    tokio::time::advance(Duration::from_secs(50)).await;
    fsm.on_event(FsmEvent::TimerFired);
    fsm.on_sent();

    let renew_xid = current_xid(&fsm);
    let new_ip = Ipv4Addr::new(192, 0, 2, 77);
    let actions = fsm.on_event(FsmEvent::Recv(ack_msg(renew_xid, new_ip, 100)));
    let params = bind_lease(&actions).expect("renew ack must bind lease");
    assert_eq!(params.yiaddr, new_ip);
    assert_eq!(fsm.leased_ip(), Some(new_ip));
    assert!(matches!(&fsm.state, DhcpState::Bound { .. }));
}

#[tokio::test(start_paused = true)]
async fn expired_bound_deadline_renews_immediately_without_panicking() {
    let mut fsm = bound_fsm(50, 87, 100);
    if let DhcpState::Bound { lease } = &mut fsm.state {
        lease.renew_at = Instant::now() - Duration::from_secs(10);
    }
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions).len(), 1);
    assert!(matches!(&fsm.state, DhcpState::Renewing { .. }));
}

#[tokio::test(start_paused = true)]
async fn delayed_wake_skips_stale_requests_and_preserves_fractional_deadlines() {
    let mut fsm = bound_fsm(50, 87, 100);
    tokio::time::advance(Duration::from_millis(99_999)).await;
    let rebind = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&rebind).len(), 1);
    assert_eq!(sends(&rebind)[0].1, Ipv4Addr::BROADCAST);
    assert_eq!(timers(&rebind), [Duration::from_millis(1)]);
    assert!(matches!(fsm.state, DhcpState::Rebind { .. }));

    // Even a matching reply cannot extend the old lease at expiry.
    tokio::time::advance(Duration::from_millis(1)).await;
    let ack = ack_msg(current_xid(&fsm), OFFER_IP, 100);
    let expired = fsm.on_event(FsmEvent::Recv(ack));
    assert_expired(&fsm, &expired);

    for wake_at_t1 in [false, true] {
        let mut fsm = bound_fsm(50, 87, 100);
        tokio::time::advance(Duration::from_secs(50)).await;
        if wake_at_t1 {
            fsm.on_event(FsmEvent::TimerFired);
        }
        tokio::time::advance(Duration::from_secs(51)).await;
        let expired = fsm.on_event(FsmEvent::TimerFired);
        assert_expired(&fsm, &expired);
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_takes_priority_when_t2_coincides_with_lease_end() {
    let mut fsm = bound_fsm(1, 2, 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(timers(&fsm.on_event(FsmEvent::TimerFired)), [Duration::from_secs(1)]);
    tokio::time::advance(Duration::from_secs(1)).await;
    let expired = fsm.on_event(FsmEvent::TimerFired);
    assert_expired(&fsm, &expired);
}

#[tokio::test(start_paused = true)]
async fn inbound_filters_drop_invalid_packets() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);

    let mut boot_request = server_msg(MessageType::Offer, xid);
    boot_request.set_opcode(Dhcpv4OpCode::BootRequest);
    assert!(fsm.on_event(FsmEvent::Recv(boot_request)).is_empty());
    assert!(matches!(&fsm.state, DhcpState::Discovering { .. }));

    let mut no_type = Dhcpv4Message::default();
    no_type.set_opcode(Dhcpv4OpCode::BootReply);
    no_type.set_xid(xid);
    assert!(fsm.on_event(FsmEvent::Recv(no_type)).is_empty());
    assert!(matches!(&fsm.state, DhcpState::Discovering { .. }));

    let unhandleable = server_msg(MessageType::Ack, xid);
    assert!(fsm.on_event(FsmEvent::Recv(unhandleable)).is_empty());
    assert!(matches!(&fsm.state, DhcpState::Discovering { .. }));

    let mut nak = server_msg(MessageType::Nak, xid);
    nak.set_yiaddr(OFFER_IP);
    assert!(fsm.on_event(FsmEvent::Recv(nak)).is_empty());
    assert!(matches!(&fsm.state, DhcpState::Discovering { .. }));
}

#[tokio::test(start_paused = true)]
async fn ack_with_mismatched_xid_discarded() {
    let (mut fsm, xid) = requesting_fsm();

    let actions = fsm.on_event(FsmEvent::Recv(ack_msg(xid.wrapping_add(7), OFFER_IP, 100)));
    assert!(actions.is_empty());
    assert!(matches!(&fsm.state, DhcpState::Requesting { .. }));
    assert_eq!(fsm.leased_ip(), None);
}

#[tokio::test(start_paused = true)]
async fn renew_dest_prefers_server_identifier_option_then_siaddr_then_broadcast() {
    // RFC 2131 §4.1: the 'server identifier' option wins over siaddr.
    let mut fsm = bound_fsm(50, 80, 200);
    if let DhcpState::Bound { lease } = &mut fsm.state {
        lease.siaddr = Ipv4Addr::new(192, 0, 2, 250);
        lease.options.insert(DhcpOption::ServerIdentifier(SERVER_IP));
    }
    tokio::time::advance(Duration::from_secs(50)).await;
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions)[0].1, SERVER_IP);
    assert!(matches!(&fsm.state, DhcpState::Renewing { .. }));

    // siaddr alone is still a valid unicast destination.
    let mut fsm = bound_fsm(50, 80, 200);
    tokio::time::advance(Duration::from_secs(50)).await;
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions)[0].1, SERVER_IP);
    assert!(matches!(&fsm.state, DhcpState::Renewing { .. }));

    // Neither is known: fall back to broadcast.
    let mut fsm = bound_fsm(50, 80, 200);
    if let DhcpState::Bound { lease } = &mut fsm.state {
        lease.siaddr = Ipv4Addr::UNSPECIFIED;
    }
    tokio::time::advance(Duration::from_secs(50)).await;
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert_eq!(sends(&actions)[0].1, Ipv4Addr::BROADCAST);
    assert!(matches!(&fsm.state, DhcpState::Renewing { .. }));
}

#[tokio::test(start_paused = true)]
async fn nak_during_renewing_halts_lease() {
    let mut fsm = bound_fsm(50, 87, 100);
    tokio::time::advance(Duration::from_secs(50)).await;
    fsm.on_event(FsmEvent::TimerFired);

    let renew_xid = current_xid(&fsm);
    assert_eq!(fsm.leased_ip(), Some(OFFER_IP));
    let actions = fsm.on_event(FsmEvent::Recv(server_msg(MessageType::Nak, renew_xid)));
    assert_eq!(timers(&actions), vec![Duration::ZERO]);
    assert!(actions.iter().any(|a| matches!(a, FsmAction::ReleaseLease)));
    assert!(matches!(&fsm.state, DhcpState::Discovering { .. }));
    assert_eq!(fsm.leased_ip(), None);
}

#[tokio::test(start_paused = true)]
async fn request_wire_fields_follow_rfc_tables() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);
    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    offer.set_siaddr(SERVER_IP);
    fsm.on_event(FsmEvent::Recv(offer));

    let actions = fsm.on_event(FsmEvent::TimerFired);
    let (msg, _) = sends(&actions)[0];
    assert!(msg.flags().broadcast(), "SELECTING request must set broadcast flag");
    assert_eq!(msg.ciaddr(), Ipv4Addr::UNSPECIFIED);
    assert!(matches!(
        msg.opts().get(OptionCode::RequestedIpAddress),
        Some(DhcpOption::RequestedIpAddress(ip)) if *ip == OFFER_IP
    ));

    let mut fsm = bound_fsm(50, 87, 100);
    tokio::time::advance(Duration::from_secs(50)).await;
    let actions = fsm.on_event(FsmEvent::TimerFired);
    let (msg, _) = sends(&actions)[0];
    assert!(!msg.flags().broadcast(), "RENEWING request must not set broadcast flag");
    assert_eq!(msg.ciaddr(), OFFER_IP);
    assert!(msg.opts().get(OptionCode::RequestedIpAddress).is_none());
}

#[tokio::test(start_paused = true)]
async fn ack_missing_required_options_keeps_requesting() {
    let (mut fsm, xid) = requesting_fsm();

    let mut no_lease_time = server_msg(MessageType::Ack, xid);
    no_lease_time.set_yiaddr(OFFER_IP);
    no_lease_time.opts_mut().insert(DhcpOption::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)));
    assert!(fsm.on_event(FsmEvent::Recv(no_lease_time)).is_empty());
    assert!(matches!(&fsm.state, DhcpState::Requesting { .. }));

    let mut no_mask = server_msg(MessageType::Ack, xid);
    no_mask.set_yiaddr(OFFER_IP);
    no_mask.opts_mut().insert(DhcpOption::AddressLeaseTime(100));
    assert!(fsm.on_event(FsmEvent::Recv(no_mask)).is_empty());
    assert!(matches!(&fsm.state, DhcpState::Requesting { .. }));
}

#[tokio::test(start_paused = true)]
async fn explicit_t1_t2_flow_to_scheduler() {
    let (mut fsm, xid) = requesting_fsm();

    let mut ack = ack_msg(xid, OFFER_IP, 1000);
    ack.opts_mut().insert(DhcpOption::Renewal(200));
    ack.opts_mut().insert(DhcpOption::Rebinding(400));
    let actions = fsm.on_event(FsmEvent::Recv(ack));
    let params = bind_lease(&actions).expect("ack must bind lease");
    assert_eq!(params.renew_time, 200);
    assert_eq!(timers(&actions), vec![Duration::from_secs(200)]);

    tokio::time::advance(Duration::from_secs(200)).await;
    let actions = fsm.on_event(FsmEvent::TimerFired);
    assert!(matches!(&fsm.state, DhcpState::Renewing { .. }));
    // (T2 - T1) / 2 = 100s exceeds the 60s floor, so this pins the explicit
    // T2: the RFC default T2 (875s) would schedule (875 - 200) / 2 = 337s.
    assert_eq!(timers(&actions), vec![Duration::from_secs(100)]);
}

#[tokio::test(start_paused = true)]
async fn request_carries_client_identifier_and_param_list() {
    let mut fsm = new_fsm();
    let xid = current_xid(&fsm);
    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    fsm.on_event(FsmEvent::Recv(offer));

    let actions = fsm.on_event(FsmEvent::TimerFired);
    let (msg, _) = sends(&actions)[0];
    let expected_id: Vec<u8> = std::iter::once(1u8).chain(TEST_MAC.octets()).collect();
    assert!(matches!(
        msg.opts().get(OptionCode::ClientIdentifier),
        Some(DhcpOption::ClientIdentifier(id)) if *id == expected_id
    ));
    assert!(matches!(
        msg.opts().get(OptionCode::ParameterRequestList),
        Some(DhcpOption::ParameterRequestList(list)) if list.len() == 10
    ));
    assert!(matches!(
        msg.opts().get(OptionCode::ClassIdentifier),
        Some(DhcpOption::ClassIdentifier(v)) if v.as_slice() == b"MSFT 5.0"
    ));
}

#[tokio::test(start_paused = true)]
async fn rebind_ack_replaces_server_identifier_for_the_next_renewal() {
    let mut fsm = bound_fsm(50, 80, 200);
    if let DhcpState::Bound { lease } = &mut fsm.state {
        lease.options.insert(DhcpOption::ServerIdentifier(SERVER_IP));
    }
    tokio::time::advance(Duration::from_secs(50)).await;
    assert_eq!(sends(&fsm.on_event(FsmEvent::TimerFired))[0].1, SERVER_IP);

    tokio::time::advance(Duration::from_secs(30)).await;
    let broadcast = fsm.on_event(FsmEvent::TimerFired);
    fsm.on_sent();
    assert_eq!(sends(&broadcast)[0].1, Ipv4Addr::BROADCAST);
    let failover = Ipv4Addr::new(192, 0, 2, 2);
    let mut ack = ack_msg(sends(&broadcast)[0].0.xid(), OFFER_IP, 100);
    ack.opts_mut().insert(DhcpOption::ServerIdentifier(failover));
    let actions = fsm.on_event(FsmEvent::Recv(ack));
    assert!(bind_lease(&actions).is_some());
    assert!(!actions.iter().any(|a| matches!(a, FsmAction::ReleaseLease)));
    assert_eq!(timers(&actions), [Duration::from_secs(50)]);
    assert!(matches!(&fsm.state, DhcpState::Bound { .. }));
    assert_eq!(fsm.leased_ip(), Some(OFFER_IP));

    tokio::time::advance(Duration::from_secs(50)).await;
    assert_eq!(sends(&fsm.on_event(FsmEvent::TimerFired))[0].1, failover);
}
