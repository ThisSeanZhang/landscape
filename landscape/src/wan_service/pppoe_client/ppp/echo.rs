use super::super::{MAX_ECHO_FAILURES, PppoeError, PppoeResult, echo_reply_is_valid_liveness};
use landscape_common::net_proto::ppp::PointToPoint;
use std::time::{Duration, Instant};

/// Echo packets are valid only while LCP is Opened (RFC 1661 §5.8).
/// Each LCP restart therefore gets a fresh failure counter.
pub(super) struct Echo {
    magic: u32,
    peer_magic: u32,
    outstanding: u8,
    interval: Duration,
    pub deadline: Instant,
    next_id: u8,
    pending: u8,
    rejected: bool,
}

impl Echo {
    pub fn new(magic: u32, peer_magic: u32, interval: Duration, now: Instant) -> Self {
        Self {
            magic,
            peer_magic,
            outstanding: 0,
            interval,
            deadline: now,
            next_id: 0,
            pending: 0,
            rejected: false,
        }
    }

    pub fn probe(&mut self, now: Instant) -> PppoeResult<Option<Vec<u8>>> {
        if self.rejected {
            self.deadline = now + self.interval;
            return Ok(None);
        }
        // A probe immediately after installation may share an interval
        // with the negotiation probe. Count that interval only once.
        if self.pending == 0 || now >= self.deadline {
            self.pending += 1;
        }
        if self.pending > MAX_ECHO_FAILURES {
            return Err(PppoeError::EchoFailed(self.pending));
        }
        let packet = PointToPoint::gen_echo_request_with_magic(self.next_id, self.magic);
        self.outstanding = self.outstanding.saturating_add(1);
        self.next_id = self.next_id.wrapping_add(1);
        self.deadline = now + self.interval;
        Ok(Some(packet))
    }

    pub fn input(&mut self, pkt: &PointToPoint) -> Option<Vec<u8>> {
        // RFC 1661 §5.6. A rejection of Echo-Request disables this optional probe.
        if pkt.code == 7 && matches!(pkt.payload.as_slice(), [9, _, _, _, ..]) {
            self.rejected = true;
            return None;
        }
        if pkt.is_echo_request() && pkt.payload.len() >= 4 {
            // One-way traffic doesn't confirm the peer can hear us.
            return Some(pkt.gen_reply_with_magic(self.magic));
        }
        if pkt.is_echo_reply()
            && (1..=self.outstanding).contains(&self.next_id.wrapping_sub(pkt.id))
            && echo_reply_is_valid_liveness(pkt, self.peer_magic)
        {
            self.outstanding = 0;
            self.pending = 0;
        }
        None
    }
}
