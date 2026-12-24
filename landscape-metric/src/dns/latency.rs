use hdrhistogram::Histogram;

use super::ranking::{LINEAR_SCAN_MAX, mix_u32};

// HdrHistogram(lowest=1, sigfig=3) has sub_bucket_count=2048, so every integer in 1..=2047
// has exact bucket width 1 (`lowest_equivalent(v) == highest_equivalent(v) == v`).
pub(super) const SMALL_LATENCY_MAX: usize = 128;
pub(super) const EXACT_HDR_MAX: usize = 2047;
const MEDIUM_LATENCY_LEN: usize = EXACT_HDR_MAX - SMALL_LATENCY_MAX;
const MEDIUM_DENSE_THRESHOLD: usize = 128;

pub(super) const LATENCY_BAND_LIMITS: [u64; 5] = [10, 50, 100, 500, 1000];

#[derive(Clone, Copy)]
pub(super) struct LatencyStats {
    pub(super) avg_ms: f64,
    pub(super) p50_ms: f64,
    pub(super) p95_ms: f64,
    pub(super) p99_ms: f64,
    pub(super) max_ms: f64,
    pub(super) bands: [u64; 6],
}

pub(super) enum MediumLatency {
    Sparse { entries: Vec<(u16, u16)>, slots: Vec<u16> },
    Dense(Box<[u16; MEDIUM_LATENCY_LEN]>),
}

impl Default for MediumLatency {
    fn default() -> Self {
        Self::Sparse { entries: Vec::new(), slots: Vec::new() }
    }
}

impl MediumLatency {
    #[inline]
    fn record(&mut self, ms: u16) -> bool {
        match self {
            Self::Dense(counts) => {
                let slot = &mut counts[ms as usize - (SMALL_LATENCY_MAX + 1)];
                if *slot == u16::MAX {
                    return false;
                }
                *slot += 1;
                true
            }
            Self::Sparse { entries, slots } => {
                if slots.is_empty() {
                    for (k, c) in entries.iter_mut() {
                        if *k == ms {
                            if *c == u16::MAX {
                                return false;
                            }
                            *c += 1;
                            return true;
                        }
                    }
                    entries.push((ms, 1));
                    if entries.len() > LINEAR_SCAN_MAX {
                        slots.resize(32, 0);
                        Self::rebuild_sparse_slots(entries, slots);
                    }
                    return true;
                }

                let mask = slots.len() - 1;
                let mut slot = mix_u32(u32::from(ms)) & mask;
                loop {
                    let raw = slots[slot];
                    if raw == 0 {
                        break;
                    }
                    let (k, c) = &mut entries[(raw - 1) as usize];
                    if *k == ms {
                        if *c == u16::MAX {
                            return false;
                        }
                        *c += 1;
                        return true;
                    }
                    slot = (slot + 1) & mask;
                }

                if entries.len() + 1 >= MEDIUM_DENSE_THRESHOLD {
                    let mut dense = Box::new([0u16; MEDIUM_LATENCY_LEN]);
                    for &(k, c) in entries.iter() {
                        dense[k as usize - (SMALL_LATENCY_MAX + 1)] = c;
                    }
                    dense[ms as usize - (SMALL_LATENCY_MAX + 1)] = 1;
                    *self = Self::Dense(dense);
                    return true;
                }

                let idx = entries.len();
                entries.push((ms, 1));
                slots[slot] = (idx + 1) as u16;
                if entries.len() * 2 > slots.len() {
                    slots.resize(slots.len() * 2, 0);
                    Self::rebuild_sparse_slots(entries, slots);
                }
                true
            }
        }
    }

    fn rebuild_sparse_slots(entries: &[(u16, u16)], slots: &mut [u16]) {
        slots.fill(0);
        let mask = slots.len() - 1;
        for (idx, &(k, _)) in entries.iter().enumerate() {
            let mut slot = mix_u32(u32::from(k)) & mask;
            while slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            slots[slot] = (idx + 1) as u16;
        }
    }
}

/// Adaptive per-bucket latency store producing identical `Histogram::<u64>::new(3)`
/// statistics while shrinking per-bucket footprint by ~5x-10x.
#[derive(Default)]
pub(super) struct CompactLatency {
    pub(super) total_count: u64,
    pub(super) small: Option<Box<[u32; SMALL_LATENCY_MAX]>>,
    pub(super) medium: MediumLatency,
    pub(super) large: Option<Box<Histogram<u64>>>,
}

impl CompactLatency {
    #[inline]
    pub(super) fn record_ms(&mut self, duration_ms: u32) {
        let clamped = duration_ms.max(1);
        self.total_count += 1;
        let idx = clamped as usize;
        if idx <= SMALL_LATENCY_MAX {
            let small = self.small.get_or_insert_with(|| Box::new([0u32; SMALL_LATENCY_MAX]));
            let slot = &mut small[idx - 1];
            if *slot < u32::MAX {
                *slot += 1;
                return;
            }
        } else if idx <= EXACT_HDR_MAX && self.medium.record(clamped as u16) {
            return;
        }

        let large = self.large.get_or_insert_with(|| {
            Box::new(Histogram::<u64>::new(3).expect("create dns large latency histogram"))
        });
        let _ = large.record(u64::from(clamped));
    }
}
