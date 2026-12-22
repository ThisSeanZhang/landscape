use super::super::{MAX_ECHO_FAILURES, PppoeError, PppoeResult, echo_reply_is_valid_liveness};
use landscape_common::net_proto::ppp::PointToPoint;
use std::time::{Duration, Instant};

/// Echo packets are valid only while LCP is Opened (RFC 1661 §5.8).
/// Each LCP restart therefore gets a fresh failure counter.
pub(super) struct Echo {
    magic: u32,
    interval: Duration,
    pub deadline: Instant,
    next_id: u8,
    pending: u8,
}

impl Echo {
    pub fn new(magic: u32, interval: Duration, now: Instant) -> Self {
        Self {
            magic,
            interval,
            deadline: now,
            next_id: 0,
            pending: 0,
        }
    }

    pub fn probe(&mut self, now: Instant) -> PppoeResult<Vec<u8>> {
        // A probe immediately after installation may share an interval
        // with the negotiation probe. Count that interval only once.
        if self.pending == 0 || now >= self.deadline {
            self.pending += 1;
        }
        if self.pending > MAX_ECHO_FAILURES {
            return Err(PppoeError::EchoFailed(self.pending));
        }
        let packet = PointToPoint::gen_echo_request_with_magic(self.next_id, self.magic);
        self.next_id = self.next_id.wrapping_add(1);
        self.deadline = now + self.interval;
        Ok(packet)
    }

    pub fn input(&mut self, pkt: &PointToPoint) -> Option<Vec<u8>> {
        if pkt.is_echo_request() {
            // One-way traffic doesn't confirm the peer can hear us.
            return Some(pkt.gen_reply_with_magic(self.magic));
        }
        if pkt.is_echo_reply()
            // Without Magic-Number negotiation, zero is expected (RFC 1661 §§5.8, 6.4).
            && (echo_reply_is_valid_liveness(pkt, self.magic)
                || (self.magic == 0 && pkt.payload.len() >= 4))
        {
            self.pending = 0;
        }
        None
    }
}
