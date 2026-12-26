//! Per-flow sample reassembly and classification driver.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::{Classification, Direction, FlowKey, IPPROTO_TCP, IPPROTO_UDP, L7Proto, Parse, Sample};
use crate::{http, signature, tls};

/// Must match `DPI_TCP_WINDOW` / `DPI_TCP_MAX_SAMPLES` / `DPI_UDP_MAX_SAMPLES`
/// in `dpi/dpi_sample.h`.
pub const TCP_WINDOW: u32 = 4096;
pub const TCP_MAX_SAMPLES: u8 = 4;
pub const UDP_MAX_SAMPLES: u8 = 3;

/// Undecided flows are force-decided (and tombstones dropped) after this long.
const DEFAULT_TTL: Duration = Duration::from_secs(10);
/// Hard cap on tracked flows so a SYN/UDP flood cannot balloon memory.
const MAX_FLOWS: usize = 65_536;
const GC_INTERVAL: Duration = Duration::from_secs(1);

/// A decided flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub key: FlowKey,
    pub dir: Direction,
    pub class: Classification,
    /// Decided by timeout with partial data (the kernel stopped sending
    /// samples before the parser was satisfied).
    pub expired: bool,
}

struct Segment {
    /// Stream offset when `anchored`, raw TCP seq otherwise.
    pos: u32,
    data: Vec<u8>,
}

enum FlowState {
    Collecting {
        dir: Direction,
        /// Positions are stream offsets from the originator ISN, so offset 0
        /// is known to be the first byte of the connection.
        anchored: bool,
        segments: Vec<Segment>,
        seen: u8,
        since: Instant,
    },
    /// Verdict already emitted; swallow the kernel's remaining samples.
    Done { since: Instant },
}

pub struct DpiEngine {
    flows: HashMap<FlowKey, FlowState>,
    ttl: Duration,
    last_gc: Instant,
    expired: Vec<Verdict>,
}

impl Default for DpiEngine {
    fn default() -> Self {
        Self::new(DEFAULT_TTL)
    }
}

impl DpiEngine {
    pub fn new(ttl: Duration) -> Self {
        Self {
            flows: HashMap::new(),
            ttl,
            last_gc: Instant::now(),
            expired: Vec::new(),
        }
    }

    pub fn tracked_flows(&self) -> usize {
        self.flows.len()
    }

    /// Feed one kernel sample; returns the verdict once the flow is decided.
    pub fn feed(&mut self, sample: Sample) -> Option<Verdict> {
        let now = Instant::now();
        self.maybe_gc(now);

        if !self.flows.contains_key(&sample.key) && self.flows.len() >= MAX_FLOWS {
            return None;
        }
        let key = sample.key;
        let state = self.flows.entry(key).or_insert_with(|| FlowState::Collecting {
            dir: sample.dir,
            anchored: sample.stream_off.is_some(),
            segments: Vec::new(),
            seen: 0,
            since: now,
        });

        let FlowState::Collecting { dir, anchored, segments, seen, .. } = state else {
            return None;
        };
        *seen = seen.saturating_add(1);

        let class = match key.l4_proto {
            IPPROTO_TCP => {
                if sample.stream_off.is_some() && !*anchored {
                    // Kernel learned the ISN mid-way (SYN of a reused tuple):
                    // restart in anchored mode.
                    *anchored = true;
                    segments.clear();
                }
                let pos = if *anchored {
                    sample.stream_off.unwrap_or(sample.tcp_seq)
                } else {
                    sample.tcp_seq
                };
                if !segments.iter().any(|s| s.pos == pos) {
                    segments.push(Segment { pos, data: sample.data });
                }
                let last = *seen >= TCP_MAX_SAMPLES
                    || (*anchored
                        && segments
                            .iter()
                            .any(|s| s.pos.saturating_add(s.data.len() as u32) >= TCP_WINDOW));
                decide_tcp(segments, *anchored, last)
            }
            // QUIC SNI (needs Initial decryption across up to 3 datagrams) is
            // not implemented yet, so the first datagram decides.
            IPPROTO_UDP => Some(classify_udp(&sample.data)),
            _ => Some(Classification::proto_only(L7Proto::Unknown)),
        };

        let dir = *dir;
        class.map(|class| {
            *state = FlowState::Done { since: now };
            Verdict { key, dir, class, expired: false }
        })
    }

    /// Verdicts for flows that stalled before the parser was satisfied (e.g.
    /// the client sent a partial request and is waiting for the server).
    /// Produced by the periodic GC inside [`Self::feed`].
    pub fn drain_expired(&mut self) -> Vec<Verdict> {
        std::mem::take(&mut self.expired)
    }

    fn maybe_gc(&mut self, now: Instant) {
        if now.duration_since(self.last_gc) < GC_INTERVAL {
            return;
        }
        self.last_gc = now;
        let ttl = self.ttl;
        let expired = &mut self.expired;
        self.flows.retain(|key, s| match s {
            FlowState::Done { since } => now.duration_since(*since) < ttl,
            FlowState::Collecting { dir, anchored, segments, since, .. } => {
                if now.duration_since(*since) < ttl {
                    return true;
                }
                if let Some(class) = decide_tcp(segments, *anchored, true) {
                    expired.push(Verdict { key: *key, dir: *dir, class, expired: true });
                }
                false
            }
        });
    }
}

/// Contiguous stream bytes.
///
/// Anchored: starts at stream offset 0; empty until the first segment of the
/// connection has been seen. Unanchored: starts at the lowest raw seq seen
/// (ordered relative to the first segment, so seq wrap-around is fine). Both
/// stop at the first hole.
fn reassemble(segments: &[Segment], anchored: bool) -> Vec<u8> {
    let Some(first) = segments.first() else { return Vec::new() };
    let anchor = if anchored { 0 } else { first.pos };
    let mut ordered: Vec<(i64, &[u8])> = segments
        .iter()
        .map(|s| (s.pos.wrapping_sub(anchor) as i32 as i64, s.data.as_slice()))
        .collect();
    ordered.sort_by_key(|(rel, _)| *rel);

    let start = if anchored { 0 } else { ordered[0].0 };
    let mut stream = Vec::new();
    for (rel, data) in ordered {
        let have_end = start + stream.len() as i64;
        if rel > have_end {
            break; // hole: a segment was not sampled (or not yet arrived)
        }
        let skip = (have_end - rel) as usize;
        if skip < data.len() {
            stream.extend_from_slice(&data[skip..]);
        }
    }
    stream
}

/// `None` = keep collecting.
fn decide_tcp(segments: &[Segment], anchored: bool, last: bool) -> Option<Classification> {
    let stream = reassemble(segments, anchored);
    if stream.is_empty() {
        // Anchored and the connection's first segment is still missing: any
        // bytes we hold are mid-stream and must not be judged on their own.
        return last.then(|| Classification::proto_only(L7Proto::Unknown));
    }
    classify_stream(&stream, last)
}

fn classify_stream(stream: &[u8], last: bool) -> Option<Classification> {
    let mut pending = None;

    match tls::parse_client_hello(stream) {
        Parse::Done(c) => return Some(c),
        Parse::NeedMore => pending = Some(L7Proto::Tls),
        Parse::NoMatch => {}
    }
    match http::parse_request(stream) {
        Parse::Done(c) => return Some(c),
        Parse::NeedMore => pending = pending.or(Some(L7Proto::Http)),
        Parse::NoMatch => {}
    }
    match signature::match_tcp(stream) {
        Parse::Done(p) => return Some(Classification::proto_only(p)),
        Parse::NeedMore => pending = pending.or(Some(L7Proto::Unknown)),
        Parse::NoMatch => {}
    }

    match pending {
        None => Some(Classification::proto_only(L7Proto::Unknown)),
        // Out of samples: report the protocol family without a name.
        Some(p) if last => Some(Classification::proto_only(p)),
        Some(_) => None,
    }
}

fn classify_udp(datagram: &[u8]) -> Classification {
    match signature::match_udp(datagram) {
        Parse::Done(p) => Classification::proto_only(p),
        _ => Classification::proto_only(L7Proto::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::tls::test_util::client_hello;

    fn key(l4: u8) -> FlowKey {
        FlowKey {
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            src_port: 50000,
            dst_port: 443,
            l4_proto: l4,
            create_time: 42,
            generation: None,
        }
    }

    /// Anchored TCP sample (kernel saw the SYN).
    fn tcp_at(idx: u8, off: u32, data: &[u8]) -> Sample {
        Sample {
            key: key(IPPROTO_TCP),
            dir: Direction::FromLan,
            pkt_idx: idx,
            tcp_seq: off.wrapping_add(0x1000),
            stream_off: Some(off),
            payload_len: data.len() as u32,
            truncated: false,
            data: data.to_vec(),
        }
    }

    /// Unanchored TCP sample (SYN not seen): raw seq only.
    fn tcp_seq(idx: u8, seq: u32, data: &[u8]) -> Sample {
        Sample {
            tcp_seq: seq,
            stream_off: None,
            ..tcp_at(idx, 0, data)
        }
    }

    fn udp(data: &[u8]) -> Sample {
        Sample {
            key: key(IPPROTO_UDP),
            tcp_seq: 0,
            stream_off: None,
            ..tcp_at(0, 0, data)
        }
    }

    #[test]
    fn single_segment_hello() {
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("one.example"), &["h2"], true, 0);
        let v = e.feed(tcp_at(0, 0, &rec)).expect("verdict");
        assert_eq!(v.class.server_name.as_deref(), Some("one.example"));
        assert_eq!(v.dir, Direction::FromLan);
        assert!(!v.expired);
        // Remaining kernel samples are swallowed.
        assert!(e.feed(tcp_at(1, rec.len() as u32, b"x")).is_none());
    }

    #[test]
    fn two_segment_hello() {
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("pq.example"), &[], true, 1600);
        let (a, b) = rec.split_at(1448);
        assert!(e.feed(tcp_at(0, 0, a)).is_none());
        let v = e.feed(tcp_at(1, a.len() as u32, b)).expect("verdict");
        assert_eq!(v.class.proto, L7Proto::Tls);
        assert_eq!(v.class.server_name.as_deref(), Some("pq.example"));
    }

    #[test]
    fn anchored_waits_for_first_segment() {
        // Second segment arrives first. With the stream anchored the engine
        // knows offset 0 is missing and must not call it Unknown.
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("ooo.example"), &[], false, 1600);
        let (a, b) = rec.split_at(1000);
        assert!(e.feed(tcp_at(0, 1000, b)).is_none());
        let v = e.feed(tcp_at(1, 0, a)).expect("verdict");
        assert_eq!(v.class.server_name.as_deref(), Some("ooo.example"));
    }

    #[test]
    fn anchored_hole_filled_later() {
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("hole.example"), &[], false, 2500);
        assert!(e.feed(tcp_at(0, 0, &rec[..1000])).is_none());
        assert!(e.feed(tcp_at(1, 2000, &rec[2000..])).is_none());
        let v = e.feed(tcp_at(2, 1000, &rec[1000..2000])).expect("verdict");
        assert_eq!(v.class.server_name.as_deref(), Some("hole.example"));
    }

    #[test]
    fn retransmission_is_deduplicated() {
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("rtx.example"), &[], false, 1600);
        let (a, b) = rec.split_at(1200);
        assert!(e.feed(tcp_at(0, 0, a)).is_none());
        assert!(e.feed(tcp_at(1, 0, a)).is_none());
        let v = e.feed(tcp_at(2, 1200, b)).expect("verdict");
        assert_eq!(v.class.server_name.as_deref(), Some("rtx.example"));
    }

    #[test]
    fn window_end_finishes_flow() {
        // Kernel stops at the 4 KiB window: a segment reaching it is the last.
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("big.example"), &[], false, 6000);
        assert!(e.feed(tcp_at(0, 0, &rec[..2048])).is_none());
        let v = e.feed(tcp_at(1, 2048, &rec[2048..4096])).expect("verdict at window end");
        assert_eq!(v.class, Classification::proto_only(L7Proto::Tls));
    }

    #[test]
    fn unanchored_fallback_with_seq_wrap() {
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("wrap.example"), &[], true, 1600);
        let (a, b) = rec.split_at(1448);
        let seq0 = u32::MAX - 100;
        assert!(e.feed(tcp_seq(0, seq0, a)).is_none());
        let v = e.feed(tcp_seq(1, seq0.wrapping_add(a.len() as u32), b)).expect("verdict");
        assert_eq!(v.class.server_name.as_deref(), Some("wrap.example"));
    }

    #[test]
    fn gives_up_after_max_samples() {
        let mut e = DpiEngine::default();
        let rec = client_hello(Some("lost.example"), &[], false, 3000);
        assert!(e.feed(tcp_at(0, 0, &rec[..500])).is_none());
        assert!(e.feed(tcp_at(1, 1000, &rec[1000..1500])).is_none());
        assert!(e.feed(tcp_at(2, 1500, &rec[1500..2000])).is_none());
        let v = e.feed(tcp_at(3, 2000, &rec[2000..2500])).expect("verdict");
        assert_eq!(v.class, Classification::proto_only(L7Proto::Tls));
    }

    #[test]
    fn unknown_tcp_is_immediate_when_anchored() {
        let mut e = DpiEngine::default();
        let v = e.feed(tcp_at(0, 0, b"\x00\x01binary")).expect("verdict");
        assert_eq!(v.class.proto, L7Proto::Unknown);
    }

    #[test]
    fn stalled_flow_expires_with_partial_verdict() {
        let mut e = DpiEngine::new(Duration::ZERO);
        let rec = client_hello(Some("stall.example"), &[], false, 1600);
        assert!(e.feed(tcp_at(0, 0, &rec[..1000])).is_none());
        e.last_gc = Instant::now() - GC_INTERVAL;
        // Any later feed runs the GC.
        let _ = e.feed(udp(b"\x00"));
        let expired = e.drain_expired();
        assert_eq!(expired.len(), 1);
        assert!(expired[0].expired);
        assert_eq!(expired[0].class, Classification::proto_only(L7Proto::Tls));
    }

    #[test]
    fn udp_first_datagram_decides() {
        let mut e = DpiEngine::default();
        let mut pkt = vec![0u8; 1250];
        pkt[0] = 0xc0;
        pkt[1..5].copy_from_slice(&1u32.to_be_bytes());
        let v = e.feed(udp(&pkt)).expect("verdict");
        assert_eq!(v.class.proto, L7Proto::Quic);
    }

    #[test]
    fn inbound_direction_is_kept() {
        let mut e = DpiEngine::default();
        let req = b"GET / HTTP/1.1\r\nHost: nas.home\r\n\r\n";
        let v = e.feed(Sample { dir: Direction::FromWan, ..tcp_at(0, 0, req) }).expect("verdict");
        assert_eq!(v.dir, Direction::FromWan);
        assert_eq!(v.class.server_name.as_deref(), Some("nas.home"));
    }

    #[test]
    fn interleaved_generations_survive_loss_reordering_and_late_samples() {
        let mut e = DpiEngine::default();
        let old = client_hello(Some("old.invalid"), &["h2"], true, 0);
        let new = client_hello(Some("new.example"), &["h2"], true, 0);
        let split = old.windows(11).position(|s| s == b"old.invalid").unwrap() + 3;
        let part = |generation, idx, off: usize, data: &[u8]| {
            let mut s = tcp_at(idx, off as u32, data);
            s.key.generation = generation;
            s
        };
        // Same tuple, CT creation time, ISN and offsets. Lose index zero
        // of the new connection and receive its suffix before a retry.
        for generation in [None, Some(0)] {
            assert!(e.feed(part(generation, 0, 0, &old[..split])).is_none());
        }
        assert!(e.feed(part(Some(1), 1, split, &new[split..])).is_none());
        let late = e.feed(part(Some(0), 1, split, &old[split..])).unwrap();
        assert_eq!(late.class.server_name.as_deref(), Some("old.invalid"));
        let current = e.feed(part(Some(1), 2, 0, &new[..split])).unwrap();
        assert_eq!(current.class.server_name.as_deref(), Some("new.example"));
        assert_eq!(current.key.generation, Some(1));
        assert!(e.feed(part(Some(0), 2, 0, &old)).is_none());
        assert!(e.feed(part(Some(1), 3, 0, &new)).is_none());
        assert_eq!(e.tracked_flows(), 3);
    }

    #[test]
    fn multi_generation_tombstone_and_collecting_ttl_eviction() {
        let ttl = Duration::from_secs(10);
        let mut e = DpiEngine::new(ttl);
        let h0 = client_hello(Some("gen0.example"), &["h2"], true, 0);
        let h1 = client_hello(Some("gen1.example"), &[], false, 1600);
        let h2 = client_hello(Some("gen2.example"), &["h2"], true, 0);
        let h3 = client_hello(Some("gen3.example"), &[], false, 1600);

        let sample_gen = |generation, idx, off: usize, data: &[u8]| {
            let mut s = tcp_at(idx, off as u32, data);
            s.key.generation = Some(generation);
            s
        };

        // gen 0: decided tombstone; gen 1: stalled collecting; gen 2: fresh tombstone;
        // gen 3: fresh collecting.
        assert_eq!(
            e.feed(sample_gen(0, 0, 0, &h0)).unwrap().class.server_name.as_deref(),
            Some("gen0.example")
        );
        assert!(e.feed(sample_gen(1, 0, 0, &h1[..1000])).is_none());
        assert_eq!(
            e.feed(sample_gen(2, 0, 0, &h2)).unwrap().class.server_name.as_deref(),
            Some("gen2.example")
        );
        assert!(e.feed(sample_gen(3, 0, 0, &h3[..1000])).is_none());
        assert_eq!(e.tracked_flows(), 4);

        // Live tombstone swallows late samples for gen 0.
        assert!(e.feed(sample_gen(0, 1, 0, &h0)).is_none());

        // Age gen 0 (tombstone) and gen 1 (collecting) past TTL, keeping gen 2/3 fresh.
        let expired_since = Instant::now() - ttl - Duration::from_secs(1);
        for generation in [0u32, 1u32] {
            let mut k = key(IPPROTO_TCP);
            k.generation = Some(generation);
            match e.flows.get_mut(&k).unwrap() {
                FlowState::Done { since } | FlowState::Collecting { since, .. } => {
                    *since = expired_since;
                }
            }
        }
        e.last_gc = Instant::now() - GC_INTERVAL;

        // Without a new sample, idle GC has not run yet.
        assert_eq!(e.tracked_flows(), 4);
        assert!(e.drain_expired().is_empty());

        // Next feed triggers GC: evicts gen 0 tombstone and force-decides gen 1 collecting.
        let _ = e.feed(udp(b"\x00"));
        let expired = e.drain_expired();
        assert_eq!(expired.len(), 1);
        assert!(expired[0].expired);
        assert_eq!(expired[0].key.generation, Some(1));
        assert_eq!(expired[0].class, Classification::proto_only(L7Proto::Tls));

        // Fresh gen 2 tombstone still swallows duplicates; fresh gen 3 completes cleanly.
        assert!(e.feed(sample_gen(2, 1, 0, &h2)).is_none());
        let v3 = e.feed(sample_gen(3, 1, 1000, &h3[1000..])).unwrap();
        assert_eq!(v3.key.generation, Some(3));
        assert_eq!(v3.class.server_name.as_deref(), Some("gen3.example"));

        // Evicted gen 0 key is no longer present in the map; feeding it again classifies anew.
        let mut k0 = key(IPPROTO_TCP);
        k0.generation = Some(0);
        assert!(!e.flows.contains_key(&k0));
        assert_eq!(e.tracked_flows(), 3); // gen 2, gen 3, plus the UDP trigger flow
        let re_gen0 = e.feed(sample_gen(0, 0, 0, &h0)).unwrap();
        assert_eq!(re_gen0.key.generation, Some(0));
        assert_eq!(re_gen0.class.server_name.as_deref(), Some("gen0.example"));
        assert_eq!(e.tracked_flows(), 4);
    }

    #[test]
    fn multi_generation_capacity_cap_and_post_gc_recovery() {
        let ttl = Duration::from_secs(10);
        let mut e = DpiEngine::new(ttl);
        let inflight = client_hello(Some("inflight.example"), &[], false, 1600);
        let fresh = client_hello(Some("recovered.example"), &["h2"], true, 0);

        let sample_gen = |generation, idx, off: usize, data: &[u8]| {
            let mut s = tcp_at(idx, off as u32, data);
            s.key.generation = Some(generation);
            s
        };

        // Keep gen 0 collecting on the shared tuple.
        assert!(e.feed(sample_gen(0, 0, 0, &inflight[..1000])).is_none());

        // Fill remaining slots up to MAX_FLOWS with unexpired tombstones so the capacity
        // check never depends on table population finishing within GC_INTERVAL.
        let live_since = Instant::now();
        e.flows.reserve(MAX_FLOWS - 1);
        for generation in 1..MAX_FLOWS as u32 {
            let mut k = key(IPPROTO_TCP);
            k.generation = Some(generation);
            e.flows.insert(k, FlowState::Done { since: live_since });
        }
        assert_eq!(e.tracked_flows(), MAX_FLOWS);

        // At capacity with unexpired tombstones: new generation is dropped, map stays bounded.
        assert!(e.feed(sample_gen(MAX_FLOWS as u32, 0, 0, &fresh)).is_none());
        assert_eq!(e.tracked_flows(), MAX_FLOWS);

        // Already-tracked gen 0 still receives its remaining segment and classifies.
        let v0 = e.feed(sample_gen(0, 1, 1000, &inflight[1000..])).unwrap();
        assert_eq!(v0.key.generation, Some(0));
        assert_eq!(v0.class.server_name.as_deref(), Some("inflight.example"));

        // Age the filler tombstones past TTL (keeping gen 0 fresh) and trigger GC.
        let expired_since = Instant::now() - ttl - Duration::from_secs(1);
        for generation in 1..MAX_FLOWS as u32 {
            let mut k = key(IPPROTO_TCP);
            k.generation = Some(generation);
            if let Some(FlowState::Done { since }) = e.flows.get_mut(&k) {
                *since = expired_since;
            }
        }
        e.last_gc = Instant::now() - GC_INTERVAL;
        let v_new = e.feed(sample_gen(MAX_FLOWS as u32, 0, 0, &fresh)).unwrap();
        assert_eq!(v_new.key.generation, Some(MAX_FLOWS as u32));
        assert_eq!(v_new.class.server_name.as_deref(), Some("recovered.example"));
        assert_eq!(e.tracked_flows(), 2); // fresh gen 0 tombstone + fresh recovered tombstone
    }
}
