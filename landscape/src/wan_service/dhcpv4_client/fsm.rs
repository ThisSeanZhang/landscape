use landscape_common::domain::wan::link::Dhcpv4ClientPhase;
use landscape_common::net::MacAddr;
use landscape_common::net_proto::dhcp::{
    Dhcpv4Message, Dhcpv4MessageType as MessageType, Dhcpv4OpCode, Dhcpv4Option as DhcpOption,
    Dhcpv4OptionCode as OptionCode, Dhcpv4Options,
};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::Instant;

use super::message::{gen_discover, gen_request};

pub(crate) const DEFAULT_TIME_OUT: u64 = 4;
const MAX_CONNECT_RETRY_BACKOFF_SECS: u64 = 10 * 60;
const DISCOVER_ATTEMPTS_PER_ROUND: u64 = 4;
const REQUEST_ATTEMPTS: u64 = 3;

fn calc_connect_retry_backoff_secs(failure_count: u32) -> u64 {
    let exp = failure_count.saturating_sub(1).min(31);
    let secs = DEFAULT_TIME_OUT.saturating_mul(1u64 << exp);
    secs.min(MAX_CONNECT_RETRY_BACKOFF_SECS)
}

fn get_new_ipv4_xid() -> u32 {
    rand::random()
}

/// RFC 2131 §4.1: retransmission delay starts at 4s and doubles with each
/// retransmission up to 64s, and every value is randomized by a uniform
/// -1..=+1 jitter.
fn retry_wait(attempts: u64) -> Duration {
    let exp = attempts.saturating_sub(1).min(4);
    let base = DEFAULT_TIME_OUT.saturating_mul(1u64 << exp);
    let jitter = rand::random::<u8>() % 3;
    Duration::from_secs(base - 1 + jitter as u64)
}

#[derive(Clone, Debug)]
pub(crate) struct OfferContext {
    pub(crate) yiaddr: Ipv4Addr,
    pub(crate) siaddr: Ipv4Addr,
    pub(crate) options: Dhcpv4Options,
}

#[derive(Clone, Debug)]
pub(crate) struct LeaseContext {
    pub(crate) xid: u32,
    pub(crate) ciaddr: Ipv4Addr,
    pub(crate) yiaddr: Ipv4Addr,
    pub(crate) siaddr: Ipv4Addr,
    pub(crate) options: Dhcpv4Options,
    pub(crate) renew_at: Instant,
    pub(crate) rebind_at: Instant,
    pub(crate) lease_at: Instant,
}

#[derive(Clone, Debug)]
pub(crate) struct LeaseParams {
    pub(crate) yiaddr: Ipv4Addr,
    pub(crate) options: Dhcpv4Options,
    pub(crate) prefix: u32,
    pub(crate) renew_time: u64,
    pub(crate) lease_time: u64,
    pub(crate) expiry: Instant,
}

#[derive(Clone, Debug)]
pub(crate) enum DhcpState {
    Discovering { xid: u32, requested: Option<Ipv4Addr> },
    Requesting { xid: u32, offer: OfferContext },
    Bound { lease: LeaseContext },
    Renewing { lease: LeaseContext },
    Rebind { lease: LeaseContext },
}

impl DhcpState {
    pub(crate) fn init(requested: Option<Ipv4Addr>) -> DhcpState {
        DhcpState::Discovering { xid: get_new_ipv4_xid(), requested }
    }
}

#[derive(Debug)]
pub(crate) enum FsmEvent {
    TimerFired,
    Recv(Dhcpv4Message),
}

#[derive(Debug)]
pub(crate) enum FsmAction {
    Send { msg: Dhcpv4Message, dest: Ipv4Addr },
    ScheduleTimer(Instant),
    BindLease(LeaseParams),
    ReleaseLease,
}

pub(crate) struct Dhcpv4Fsm {
    pub(crate) state: DhcpState,
    pub(crate) attempts: u64,
    pub(crate) connect_failure_count: u32,
    request_sent_at: Option<Instant>,
    mac_addr: MacAddr,
    hostname: String,
}

impl Dhcpv4Fsm {
    pub(crate) fn new(mac_addr: MacAddr, hostname: String) -> Self {
        Self {
            state: DhcpState::init(None),
            attempts: 0,
            connect_failure_count: 0,
            request_sent_at: None,
            mac_addr,
            hostname,
        }
    }

    fn lease(&self) -> Option<&LeaseContext> {
        match &self.state {
            DhcpState::Bound { lease }
            | DhcpState::Renewing { lease }
            | DhcpState::Rebind { lease } => Some(lease),
            _ => None,
        }
    }

    pub(crate) fn leased_ip(&self) -> Option<Ipv4Addr> {
        self.lease().map(lease_ip)
    }

    /// Called only after the socket accepts the datagram. An ACK can be for
    /// any transmission with the same xid, including the original request.
    pub(crate) fn on_sent(&mut self) {
        if matches!(
            self.state,
            DhcpState::Requesting { .. } | DhcpState::Renewing { .. } | DhcpState::Rebind { .. }
        ) {
            self.request_sent_at.get_or_insert_with(Instant::now);
        }
    }

    pub(crate) fn runtime_status(&self) -> Dhcpv4ClientPhase {
        match &self.state {
            DhcpState::Discovering { .. } => Dhcpv4ClientPhase::Discovering {
                attempts: self.attempts,
                backoff_rounds: self.connect_failure_count,
            },
            DhcpState::Requesting { offer, .. } => {
                Dhcpv4ClientPhase::Requesting { offered_ip: offer.yiaddr }
            }
            DhcpState::Bound { lease } => {
                let (ip, prefix, lease_secs, renew_secs) = lease_projection(lease);
                Dhcpv4ClientPhase::Bound { ip, prefix, lease_secs, renew_secs }
            }
            DhcpState::Renewing { lease } => Dhcpv4ClientPhase::Renewing { ip: lease_ip(lease) },
            DhcpState::Rebind { lease } => Dhcpv4ClientPhase::Rebinding { ip: lease_ip(lease) },
        }
    }

    pub(crate) fn on_event(&mut self, event: FsmEvent) -> Vec<FsmAction> {
        let now = Instant::now();
        // A late wake-up can skip T1 or T2, or race a reply at expiration.
        // Never send another REQUEST or accept an ACK for an expired lease.
        if self.lease().is_some_and(|lease| now >= lease.lease_at) {
            self.state = DhcpState::init(None);
            self.attempts = 0;
            let mut actions = vec![FsmAction::ReleaseLease];
            actions.extend(self.on_timer(now));
            return actions;
        }
        match event {
            FsmEvent::TimerFired => self.on_timer(now),
            FsmEvent::Recv(msg) => self.on_recv(msg, now),
        }
    }

    fn on_timer(&mut self, now: Instant) -> Vec<FsmAction> {
        let state = std::mem::replace(&mut self.state, DhcpState::init(None));
        match state {
            DhcpState::Discovering { xid, requested } => {
                if self.attempts >= DISCOVER_ATTEMPTS_PER_ROUND {
                    self.connect_failure_count = self.connect_failure_count.saturating_add(1);
                    let backoff = calc_connect_retry_backoff_secs(self.connect_failure_count);
                    tracing::warn!(
                        "DHCPv4 discover timeout exceeded limit, retry in {}s (failure_count={})",
                        backoff,
                        self.connect_failure_count
                    );
                    self.state = DhcpState::init(None);
                    self.attempts = 0;
                    return vec![FsmAction::ScheduleTimer(now + Duration::from_secs(backoff))];
                }
                self.attempts += 1;
                let use_broadcast = self.attempts <= 2;
                let msg =
                    gen_discover(xid, self.mac_addr, requested, &self.hostname, use_broadcast);
                self.state = DhcpState::Discovering { xid, requested };
                vec![
                    FsmAction::Send { msg, dest: Ipv4Addr::BROADCAST },
                    FsmAction::ScheduleTimer(now + retry_wait(self.attempts)),
                ]
            }
            DhcpState::Requesting { xid, offer } => {
                if self.attempts >= REQUEST_ATTEMPTS {
                    tracing::warn!("DHCPv4 request attempts exhausted, restart discover");
                    self.state = DhcpState::init(None);
                    self.attempts = 0;
                    return self.on_timer(now);
                }
                self.attempts += 1;
                let mut options = offer.options.clone();
                if options.get(OptionCode::ServerIdentifier).is_none()
                    && !offer.siaddr.is_unspecified()
                {
                    options.insert(DhcpOption::ServerIdentifier(offer.siaddr));
                }
                // RFC 2131 §4.3.2: the SELECTING request always sends ciaddr =
                // 0 and the offered address in the 'requested IP address'
                // option, regardless of what the OFFER carried.
                let msg = gen_request(
                    xid,
                    self.mac_addr,
                    Ipv4Addr::UNSPECIFIED,
                    offer.yiaddr,
                    options,
                    &self.hostname,
                );
                self.state = DhcpState::Requesting { xid, offer };
                vec![
                    FsmAction::Send { msg, dest: Ipv4Addr::BROADCAST },
                    FsmAction::ScheduleTimer(now + retry_wait(self.attempts)),
                ]
            }
            DhcpState::Bound { mut lease } => {
                if now < lease.renew_at {
                    let deadline = lease.renew_at;
                    self.state = DhcpState::Bound { lease };
                    return vec![FsmAction::ScheduleTimer(deadline)];
                }
                lease.xid = get_new_ipv4_xid();
                self.request_sent_at = None;
                lease.ciaddr = lease.yiaddr;
                lease.yiaddr = Ipv4Addr::UNSPECIFIED;
                self.attempts = 0;
                self.lease_request(lease, now)
            }
            DhcpState::Renewing { mut lease } => {
                if now >= lease.rebind_at {
                    lease.xid = get_new_ipv4_xid();
                    self.request_sent_at = None;
                }
                self.lease_request(lease, now)
            }
            DhcpState::Rebind { lease } => self.lease_request(lease, now),
        }
    }

    fn lease_request(&mut self, lease: LeaseContext, now: Instant) -> Vec<FsmAction> {
        let msg = gen_request(
            lease.xid,
            self.mac_addr,
            lease.ciaddr,
            lease.yiaddr,
            Dhcpv4Options::default(),
            &self.hostname,
        );
        let (dest, deadline) = if now >= lease.rebind_at {
            let deadline = lease.lease_at;
            self.state = DhcpState::Rebind { lease };
            (Ipv4Addr::BROADCAST, deadline)
        } else {
            // RFC 2131 §4.1: prefer the server identifier from the latest ACK.
            let dest = match lease.options.get(OptionCode::ServerIdentifier) {
                Some(DhcpOption::ServerIdentifier(addr)) => *addr,
                _ if !lease.siaddr.is_unspecified() => lease.siaddr,
                _ => Ipv4Addr::BROADCAST,
            };
            let deadline = lease.rebind_at;
            self.state = DhcpState::Renewing { lease };
            (dest, deadline)
        };

        // RFC 2131 §4.4.5: the 60s floor applies only to retransmissions.
        // T2 and expiry take precedence, including for sub-second remainders.
        let remaining = deadline - now;
        let wait = (remaining / 2).max(Duration::from_secs(60)).min(remaining);
        vec![FsmAction::Send { msg, dest }, FsmAction::ScheduleTimer(now + wait)]
    }

    fn on_recv(&mut self, dhcp: Dhcpv4Message, now: Instant) -> Vec<FsmAction> {
        if dhcp.opcode() != Dhcpv4OpCode::BootReply {
            tracing::error!("is not server op");
            return vec![];
        }

        if dhcp.xid() != self.current_xid() {
            return vec![];
        }

        let Some(DhcpOption::MessageType(msg_type)) = dhcp.opts().get(OptionCode::MessageType)
        else {
            return vec![];
        };
        let msg_type = *msg_type;

        if !self.can_handle_message(&msg_type) {
            tracing::error!("self: {:?}", self.state);
            tracing::error!("current status can not handle this status");
            return vec![];
        }

        tracing::debug!("recv msg: {dhcp:?}");

        match (msg_type, &self.state) {
            (MessageType::Offer, DhcpState::Discovering { .. }) => {
                if matches!(
                    dhcp.opts().get(OptionCode::AddressLeaseTime),
                    Some(DhcpOption::AddressLeaseTime(0))
                ) {
                    return vec![];
                }
                let xid = dhcp.xid();
                let offer = OfferContext {
                    yiaddr: dhcp.yiaddr(),
                    siaddr: dhcp.siaddr(),
                    options: dhcp.opts().clone(),
                };
                self.state = DhcpState::Requesting { xid, offer };
                self.request_sent_at = None;
                self.attempts = 0;
                tracing::debug!("current status move to: {:#?}", self.state);
                vec![FsmAction::ScheduleTimer(now)]
            }
            (
                MessageType::Ack,
                DhcpState::Requesting { .. }
                | DhcpState::Renewing { .. }
                | DhcpState::Rebind { .. },
            ) => self.handle_ack(dhcp, now),
            (
                MessageType::Nak,
                DhcpState::Requesting { .. }
                | DhcpState::Renewing { .. }
                | DhcpState::Rebind { .. },
            ) => {
                // Requesting has not applied an address yet.
                let had_lease = self.lease().is_some();
                self.state = DhcpState::init(None);
                self.attempts = 0;
                let mut actions = vec![FsmAction::ScheduleTimer(now)];
                if had_lease {
                    actions.insert(0, FsmAction::ReleaseLease);
                }
                actions
            }
            _ => vec![],
        }
    }

    fn handle_ack(&mut self, dhcp: Dhcpv4Message, now: Instant) -> Vec<FsmAction> {
        let Some(request_sent_at) = self.request_sent_at else {
            return vec![];
        };
        let expected = self.expected_yiaddr().expect("state checked by can_handle_message");
        if !(expected.is_unspecified() || dhcp.yiaddr() == expected) {
            tracing::error!("IP 地址不符合: new ip: {:?}, old ip: {:?}", dhcp.yiaddr(), expected);
            return vec![];
        }

        let new_ciaddr = dhcp.ciaddr();
        let new_yiaddr = dhcp.yiaddr();
        let new_siaddr = dhcp.siaddr();

        let options = dhcp.opts().clone();
        let Some((renew_time, rebinding_time, lease_time)) = get_renew_times(&options) else {
            tracing::error!("can not read renew time options");
            return vec![];
        };

        let Some(DhcpOption::SubnetMask(mask)) = options.get(OptionCode::SubnetMask) else {
            tracing::error!("can not read mask in options");
            return vec![];
        };

        let prefix = u32::from_be_bytes(mask.octets()).count_ones();

        // RFC 2131 §§4.4.1, 4.4.5: time spent waiting for the ACK is part of the lease.
        let lease_at = request_sent_at + lease_time;
        if now >= lease_at {
            tracing::warn!("Ignoring DHCP ACK for an expired lease");
            return vec![];
        }
        tracing::info!(
            "start Bound ip: {} {} {} {:?}",
            new_ciaddr,
            new_yiaddr,
            new_siaddr,
            options
        );
        let renew_at = request_sent_at + renew_time;
        let lease = LeaseContext {
            xid: get_new_ipv4_xid(),
            ciaddr: new_ciaddr,
            yiaddr: new_yiaddr,
            siaddr: new_siaddr,
            options: options.clone(),
            renew_at,
            rebind_at: request_sent_at + rebinding_time,
            lease_at,
        };

        tracing::debug!("current status move to: {:#?}", DhcpState::Bound { lease: lease.clone() });
        self.state = DhcpState::Bound { lease };
        self.attempts = 0;
        self.connect_failure_count = 0;

        vec![
            FsmAction::BindLease(LeaseParams {
                yiaddr: new_yiaddr,
                options,
                prefix,
                renew_time: lifetime_secs(renew_at, now),
                lease_time: lifetime_secs(lease_at, now),
                expiry: lease_at,
            }),
            FsmAction::ScheduleTimer(renew_at),
        ]
    }

    fn current_xid(&self) -> u32 {
        match &self.state {
            DhcpState::Discovering { xid, .. } | DhcpState::Requesting { xid, .. } => *xid,
            DhcpState::Bound { lease }
            | DhcpState::Renewing { lease }
            | DhcpState::Rebind { lease } => lease.xid,
        }
    }

    fn expected_yiaddr(&self) -> Option<Ipv4Addr> {
        match &self.state {
            DhcpState::Requesting { offer, .. } => Some(offer.yiaddr),
            DhcpState::Bound { lease }
            | DhcpState::Renewing { lease }
            | DhcpState::Rebind { lease } => Some(lease.yiaddr),
            _ => None,
        }
    }

    fn can_handle_message(&self, message_type: &MessageType) -> bool {
        match &self.state {
            DhcpState::Discovering { .. } => matches!(message_type, MessageType::Offer),
            DhcpState::Requesting { .. }
            | DhcpState::Renewing { .. }
            | DhcpState::Rebind { .. } => {
                matches!(message_type, MessageType::Ack | MessageType::Nak)
            }
            _ => false,
        }
    }
}

// ip addr accepts whole seconds only. Keep a live fractional second usable
// until the FSM releases the address at its exact deadline.
fn lifetime_secs(deadline: Instant, now: Instant) -> u64 {
    let remaining = deadline.saturating_duration_since(now);
    remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)
}

fn lease_ip(lease: &LeaseContext) -> Ipv4Addr {
    if lease.yiaddr.is_unspecified() { lease.ciaddr } else { lease.yiaddr }
}

fn lease_projection(lease: &LeaseContext) -> (Ipv4Addr, u8, u64, u64) {
    let ip = lease_ip(lease);
    let prefix = match lease.options.get(OptionCode::SubnetMask) {
        Some(DhcpOption::SubnetMask(mask)) => u32::from_be_bytes(mask.octets()).count_ones() as u8,
        _ => 0,
    };
    let (renew, _, lease_time) = get_renew_times(&lease.options).unwrap_or_default();
    (ip, prefix, lease_time.as_secs(), renew.as_secs())
}

pub(crate) fn get_renew_times(options: &Dhcpv4Options) -> Option<(Duration, Duration, Duration)> {
    let lease = match options.get(OptionCode::AddressLeaseTime)? {
        DhcpOption::AddressLeaseTime(t) if *t > 0 => Duration::from_secs(u64::from(*t)),
        _ => return None,
    };
    let default_renew = lease / 2;
    let default_rebind = lease * 7 / 8;

    let renew = match options.get(OptionCode::Renewal) {
        Some(DhcpOption::Renewal(t)) => Duration::from_secs(u64::from(*t)),
        _ => default_renew,
    };
    let rebind = match options.get(OptionCode::Rebinding) {
        Some(DhcpOption::Rebinding(t)) => Duration::from_secs(u64::from(*t)),
        _ => default_rebind,
    };
    if !renew.is_zero() && renew < rebind && rebind < lease {
        Some((renew, rebind, lease))
    } else {
        Some((default_renew, default_rebind, lease))
    }
}
