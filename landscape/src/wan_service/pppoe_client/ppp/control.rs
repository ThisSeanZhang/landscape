//! The Configure exchange shared by LCP, IPCP and IPv6CP (RFC 1661 §4).
//! A machine exists from the first local Request until its layer goes down.
//! The owner handles opening/closing the layer and executing I/O.
use std::time::{Duration, Instant};

use landscape_common::net_proto::ppp::PointToPoint;

use super::super::{DEFAULT_TIMEOUT, MAX_NAK_LOOPS, PppoeError, PppoeResult};

pub(super) const RETRY: Duration = Duration::from_secs(DEFAULT_TIMEOUT);

pub(super) enum Decision<T> {
    Ack(T),
    Nak(Vec<u8>),
    Reject(Vec<u8>),
    Ignore,
}

pub(super) trait Protocol {
    type Local: Copy;
    type Peer: Copy;
    const NUMBER: u16;
    const RETRIES: u8;
    fn options(local: Self::Local) -> Vec<u8>;
    fn request(
        &self,
        local: Self::Local,
        options: &[&[u8]],
        escalate: bool,
    ) -> PppoeResult<Decision<Self::Peer>>;
    fn nak(local: Self::Local, options: &[&[u8]]) -> Option<Self::Local>;
    fn reject(local: Self::Local, _options: &[&[u8]]) -> PppoeResult<Self::Local>;
    fn exhausted() -> PppoeError;
    fn timeout() -> PppoeError;
}

// Preserve exact wire order and lengths. Never treat a truncated tail as a
// successfully parsed prefix.
pub(super) fn options(mut input: &[u8]) -> Option<Vec<&[u8]>> {
    let mut result = Vec::new();
    while !input.is_empty() {
        let len = usize::from(*input.get(1)?);
        if len < 2 {
            return None;
        }
        let (option, rest) = input.split_at_checked(len)?;
        result.push(option);
        input = rest;
    }
    Some(result)
}

struct Request<L> {
    value: L,
    packet: PointToPoint,
}

// Both directions must agree. The peer's options exist only in states
// where we have acknowledged the entire peer request.
enum State<R> {
    ReqSent,
    AckSent(R),
    AckRcvd,
    Opened(R),
}

pub(super) struct ControlFsm<P: Protocol> {
    policy: P,
    local: Request<P::Local>,
    state: State<P::Peer>,
    deadline: Instant,
    retries: u8,
    sent_naks: u8,
    received_naks: u8,
}

impl<P: Protocol> ControlFsm<P> {
    fn request(local: P::Local, id: u8) -> Request<P::Local> {
        let payload = P::options(local);
        Request {
            value: local,
            packet: PointToPoint {
                protocol: P::NUMBER,
                code: 1,
                id,
                length: payload.len() as u16 + 4,
                payload,
            },
        }
    }

    pub(super) fn start(policy: P, local: P::Local, id: u8, now: Instant) -> (Self, Vec<u8>) {
        let pending = Self::request(local, id);
        let frame = pending.packet.convert_to_payload();
        (
            Self {
                policy,
                local: pending,
                state: State::ReqSent,
                deadline: now + RETRY,
                retries: P::RETRIES,
                sent_naks: 0,
                received_naks: 0,
            },
            frame,
        )
    }

    pub(super) fn opened(&self) -> Option<(P::Local, P::Peer)> {
        match self.state {
            State::Opened(peer) => Some((self.local.value, peer)),
            _ => None,
        }
    }

    pub(super) fn last_id(&self) -> u8 {
        self.local.packet.id
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.opened().is_none().then_some(self.deadline)
    }

    // Change the Identifier after a valid reply or an option change.
    // A plain retransmission can reuse the old one (RFC 1661 §5.1).
    fn replace_request(&mut self, local: P::Local, now: Instant) -> Vec<u8> {
        self.local = Self::request(local, self.last_id().wrapping_add(1));
        if !matches!(self.state, State::AckSent(_)) {
            self.state = State::ReqSent;
        }
        self.deadline = now + RETRY;
        self.local.packet.convert_to_payload()
    }

    pub(super) fn timeout(&mut self, now: Instant) -> PppoeResult<Option<Vec<u8>>> {
        if self.deadline > now || self.opened().is_some() {
            return Ok(None);
        }
        self.retries = self.retries.checked_sub(1).ok_or_else(P::timeout)?;
        self.deadline = now + RETRY;
        if matches!(self.state, State::AckRcvd) {
            return Ok(Some(self.replace_request(self.local.value, now)));
        }
        Ok(Some(self.local.packet.convert_to_payload()))
    }

    pub(super) fn input(
        &mut self,
        pkt: &PointToPoint,
        now: Instant,
    ) -> PppoeResult<Option<Vec<u8>>> {
        if pkt.protocol != P::NUMBER {
            return Ok(None);
        }
        if pkt.is_request() {
            let Some(opts) = options(&pkt.payload) else { return Ok(None) };
            let local = self.local.value;
            let decision = self.policy.request(local, &opts, self.sent_naks >= MAX_NAK_LOOPS)?;
            let response = match decision {
                Decision::Ignore => return Ok(None),
                Decision::Ack(peer) => {
                    self.sent_naks = 0;
                    self.state = match self.state {
                        State::ReqSent | State::AckSent(_) => State::AckSent(peer),
                        State::AckRcvd | State::Opened(_) => State::Opened(peer),
                    };
                    return Ok(Some(pkt.gen_ack()));
                }
                Decision::Nak(bytes) => {
                    self.sent_naks = self.sent_naks.saturating_add(1);
                    pkt.gen_nak(bytes)
                }
                Decision::Reject(bytes) => pkt.gen_reject(bytes),
            };
            // While the other NCP is still negotiating, a new unacceptable
            // request invalidates even an already agreed peer address.
            match self.state {
                State::AckSent(_) => self.state = State::ReqSent,
                State::Opened(_) => {
                    self.state = State::AckRcvd;
                    self.deadline = now + RETRY;
                }
                _ => {}
            }
            return Ok(Some(response));
        }

        if pkt.id != self.last_id() || !matches!(self.state, State::ReqSent | State::AckSent(_)) {
            return Ok(None);
        }
        let pending = &self.local;
        if pkt.is_ack() {
            // An Ack must reproduce every option in the original order (RFC 1661 §5.2).
            if pkt.payload != pending.packet.payload {
                return Ok(None);
            }
            self.state = match self.state {
                State::AckSent(peer) => State::Opened(peer),
                _ => State::AckRcvd,
            };
            self.received_naks = 0;
            self.deadline = now + RETRY;
            return Ok(None);
        }
        let Some(opts) = options(&pkt.payload).filter(|o| !o.is_empty()) else { return Ok(None) };
        let next = if pkt.is_nak() {
            let Some(next) = P::nak(pending.value, &opts) else { return Ok(None) };
            if self.received_naks >= MAX_NAK_LOOPS {
                return Err(P::exhausted());
            }
            self.received_naks += 1;
            next
        } else if pkt.is_reject() {
            // Reject must preserve the rejected options and their order (RFC 1661 §5.4).
            let Some(sent) = options(&pending.packet.payload) else { return Ok(None) };
            let mut sent = sent.into_iter();
            if !opts.iter().all(|opt| sent.any(|s| s == *opt)) {
                return Ok(None);
            }
            P::reject(pending.value, &opts)?
        } else {
            return Ok(None);
        };
        Ok(Some(self.replace_request(next, now)))
    }
}
