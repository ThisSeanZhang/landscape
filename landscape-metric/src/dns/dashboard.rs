use std::cmp::Ordering;
use std::net::IpAddr;
use std::sync::Arc;

use hdrhistogram::Histogram;
use landscape_common::system::metric::dns::DnsStatEntry;

use super::bucket::{quantile_or_zero, to_usize};
use super::interner::{ClientInterner, DomainInterner, cmp_canonical_ip_lex};
use super::latency::{
    CompactLatency, EXACT_HDR_MAX, LATENCY_BAND_LIMITS, LatencyStats, MediumLatency,
    SMALL_LATENCY_MAX,
};
use super::window::DnsMinuteBucket;
use crate::runtime::clean_ip_string;

pub(super) const DASHBOARD_TOP_LIMIT: usize = 10;
pub(super) const SCRATCH_SHRINK_THRESHOLD: usize = 4_096;
pub(super) const SCRATCH_SHRINK_TARGET: usize = 1_024;

pub(super) type TopDomainsBuf = [(Option<Arc<str>>, u64); DASHBOARD_TOP_LIMIT];
pub(super) type TopClientsBuf = [(Option<IpAddr>, u64); DASHBOARD_TOP_LIMIT];
pub(super) type TopSlowestBuf = [(Option<Arc<str>>, u64, f64); DASHBOARD_TOP_LIMIT];

/// Engine-owned accumulation scratch buffer (pooled in `DnsRecentWindow`, dropped when the
/// engine is released so zero TLS memory lingers after shutdown).
pub(super) struct ReadScratch {
    pub(super) domain_counts: Vec<u64>,
    pub(super) blocked_counts: Vec<u64>,
    pub(super) client_counts: Vec<u64>,
    pub(super) slow_stats: Vec<(u64, u64)>,
    pub(super) touched_domains: Vec<u32>,
    pub(super) touched_blocked: Vec<u32>,
    pub(super) touched_clients: Vec<u32>,
    pub(super) touched_slow: Vec<u32>,
    lat_counts: Box<[u64; EXACT_HDR_MAX + 1]>,
    large_hist: Option<Histogram<u64>>,
}

impl Default for ReadScratch {
    fn default() -> Self {
        Self {
            domain_counts: Vec::new(),
            blocked_counts: Vec::new(),
            client_counts: Vec::new(),
            slow_stats: Vec::new(),
            touched_domains: Vec::new(),
            touched_blocked: Vec::new(),
            touched_clients: Vec::new(),
            touched_slow: Vec::new(),
            lat_counts: Box::new([0u64; EXACT_HDR_MAX + 1]),
            large_hist: None,
        }
    }
}

impl ReadScratch {
    pub(super) fn prepare_ranking(&mut self, domain_slots: usize, client_slots: usize) {
        if self.domain_counts.len() < domain_slots {
            self.domain_counts.resize(domain_slots, 0);
        }
        if self.blocked_counts.len() < domain_slots {
            self.blocked_counts.resize(domain_slots, 0);
        }
        if self.slow_stats.len() < domain_slots {
            self.slow_stats.resize(domain_slots, (0, 0));
        }
        if self.client_counts.len() < client_slots {
            self.client_counts.resize(client_slots, 0);
        }
    }

    #[inline]
    pub(super) fn add_bucket_rankings(&mut self, bucket: &DnsMinuteBucket) {
        for entry in bucket.top_domains.entries() {
            let slot = &mut self.domain_counts[entry.id as usize];
            if *slot == 0 {
                self.touched_domains.push(entry.id);
            }
            *slot += u64::from(entry.count);
        }
        for entry in bucket.top_blocked.entries() {
            let slot = &mut self.blocked_counts[entry.id as usize];
            if *slot == 0 {
                self.touched_blocked.push(entry.id);
            }
            *slot += u64::from(entry.count);
        }
        for entry in bucket.top_clients.entries() {
            let slot = &mut self.client_counts[entry.id as usize];
            if *slot == 0 {
                self.touched_clients.push(entry.id);
            }
            *slot += u64::from(entry.count);
        }
        for entry in bucket.slowest.entries() {
            let slot = &mut self.slow_stats[entry.id as usize];
            if slot.0 == 0 {
                self.touched_slow.push(entry.id);
            }
            slot.0 += u64::from(entry.count);
            slot.1 += entry.sum_ms;
        }
    }

    #[inline]
    pub(super) fn add_bucket_latency(
        &mut self,
        lat: &CompactLatency,
        total_samples: &mut u64,
        max_exact_ms: &mut usize,
        has_large: &mut bool,
    ) {
        if lat.total_count == 0 {
            return;
        }
        *total_samples += lat.total_count;
        if let Some(small) = &lat.small {
            for (i, &c) in small.iter().enumerate() {
                if c != 0 {
                    let ms = i + 1;
                    self.lat_counts[ms] += u64::from(c);
                    if ms > *max_exact_ms {
                        *max_exact_ms = ms;
                    }
                }
            }
        }
        match &lat.medium {
            MediumLatency::Sparse { entries, .. } => {
                for &(ms, c) in entries {
                    let idx = ms as usize;
                    self.lat_counts[idx] += u64::from(c);
                    if idx > *max_exact_ms {
                        *max_exact_ms = idx;
                    }
                }
            }
            MediumLatency::Dense(arr) => {
                for (i, &c) in arr.iter().enumerate() {
                    if c != 0 {
                        let ms = SMALL_LATENCY_MAX + 1 + i;
                        self.lat_counts[ms] += u64::from(c);
                        if ms > *max_exact_ms {
                            *max_exact_ms = ms;
                        }
                    }
                }
            }
        }
        if let Some(large) = &lat.large {
            if !*has_large {
                let hist = self.large_hist.get_or_insert_with(|| {
                    Histogram::<u64>::new(3).expect("create dns read scratch histogram")
                });
                hist.reset();
                *has_large = true;
            }
            let _ = self.large_hist.as_mut().expect("initialized").add(large.as_ref());
        }
    }

    /// Computes exact `HdrHistogram(sigfig=3)` quantiles, mean, max, and bands.
    ///
    /// When `has_large` is false (all latencies in `1..=2047 ms`, where every integer has
    /// `HdrHistogram(sigfig=3)` bucket width 1), computes all statistics in a single linear
    /// pass over `lat_counts[1..=max_exact_ms]` without touching `Histogram<u64>`.
    pub(super) fn finish_latency(
        &mut self,
        total_samples: u64,
        max_exact_ms: usize,
        has_large: bool,
    ) -> LatencyStats {
        if total_samples == 0 {
            return LatencyStats {
                avg_ms: 0.0,
                p50_ms: 0.0,
                p95_ms: 0.0,
                p99_ms: 0.0,
                max_ms: 0.0,
                bands: [0; 6],
            };
        }

        if has_large {
            let hist = self.large_hist.as_mut().expect("large_hist initialized");
            for ms in 1..=max_exact_ms {
                let count = self.lat_counts[ms];
                if count != 0 {
                    let _ = hist.record_n(ms as u64, count);
                    self.lat_counts[ms] = 0;
                }
            }
            let mut bands = [0u64; 6];
            for sample in hist.iter_recorded() {
                let band = LATENCY_BAND_LIMITS
                    .partition_point(|&limit| limit < sample.value_iterated_to());
                bands[band] += sample.count_since_last_iteration();
            }
            return LatencyStats {
                avg_ms: hist.mean(),
                p50_ms: quantile_or_zero(hist, 0.50),
                p95_ms: quantile_or_zero(hist, 0.95),
                p99_ms: quantile_or_zero(hist, 0.99),
                max_ms: hist.max() as f64,
                bands,
            };
        }

        let total_f64 = total_samples as f64;
        let target_50 = ((0.50 * total_f64).ceil() as u64).max(1);
        let target_95 = ((0.95 * total_f64).ceil() as u64).max(1);
        let target_99 = ((0.99 * total_f64).ceil() as u64).max(1);

        let mut cum = 0u64;
        let mut weighted_sum = 0u128;
        let mut p50_ms = 0.0;
        let mut p95_ms = 0.0;
        let mut p99_ms = 0.0;
        let mut bands = [0u64; 6];

        for ms in 1..=max_exact_ms {
            let c = self.lat_counts[ms];
            if c == 0 {
                continue;
            }
            self.lat_counts[ms] = 0;
            weighted_sum += (ms as u128) * u128::from(c);

            let prev = cum;
            cum += c;
            if prev < target_50 && cum >= target_50 {
                p50_ms = ms as f64;
            }
            if prev < target_95 && cum >= target_95 {
                p95_ms = ms as f64;
            }
            if prev < target_99 && cum >= target_99 {
                p99_ms = ms as f64;
            }

            let band = if ms <= 10 {
                0
            } else if ms <= 50 {
                1
            } else if ms <= 100 {
                2
            } else if ms <= 500 {
                3
            } else if ms <= 1000 {
                4
            } else {
                5
            };
            bands[band] += c;
        }

        LatencyStats {
            avg_ms: (weighted_sum as f64) / total_f64,
            p50_ms,
            p95_ms,
            p99_ms,
            max_ms: max_exact_ms as f64,
            bands,
        }
    }

    pub(super) fn select_top_domains(
        counts: &mut [u64],
        touched: &mut Vec<u32>,
        domains: &DomainInterner,
    ) -> TopDomainsBuf {
        let mut top_ids = [(0u32, 0u64); DASHBOARD_TOP_LIMIT];
        let mut top_len = 0usize;

        for id in touched.drain(..) {
            let count = counts[id as usize];
            counts[id as usize] = 0;

            if top_len == DASHBOARD_TOP_LIMIT {
                let (worst_id, worst_count) = top_ids[DASHBOARD_TOP_LIMIT - 1];
                if count < worst_count {
                    continue;
                }
                if count == worst_count && domains.name(id) >= domains.name(worst_id) {
                    continue;
                }
            }

            let name = domains.name(id);
            let mut pos = top_len.min(DASHBOARD_TOP_LIMIT - 1);
            if top_len < DASHBOARD_TOP_LIMIT {
                top_len += 1;
            }
            while pos > 0 {
                let (prev_id, prev_count) = top_ids[pos - 1];
                if count > prev_count || (count == prev_count && name < domains.name(prev_id)) {
                    top_ids[pos] = top_ids[pos - 1];
                    pos -= 1;
                } else {
                    break;
                }
            }
            top_ids[pos] = (id, count);
        }

        std::array::from_fn(|i| {
            if i < top_len {
                let (id, count) = top_ids[i];
                (Some(Arc::clone(domains.arc(id))), count)
            } else {
                (None, 0)
            }
        })
    }

    pub(super) fn select_top_clients(
        counts: &mut [u64],
        touched: &mut Vec<u32>,
        clients: &ClientInterner,
    ) -> TopClientsBuf {
        let mut top_ips = [(0u32, 0u64); DASHBOARD_TOP_LIMIT];
        let mut top_len = 0usize;

        for id in touched.drain(..) {
            let count = counts[id as usize];
            counts[id as usize] = 0;

            if top_len == DASHBOARD_TOP_LIMIT {
                let (worst_id, worst_count) = top_ips[DASHBOARD_TOP_LIMIT - 1];
                if count < worst_count {
                    continue;
                }
                if count == worst_count
                    && cmp_canonical_ip_lex(clients.ip(id), clients.ip(worst_id)) != Ordering::Less
                {
                    continue;
                }
            }

            let ip = clients.ip(id);
            let mut pos = top_len.min(DASHBOARD_TOP_LIMIT - 1);
            if top_len < DASHBOARD_TOP_LIMIT {
                top_len += 1;
            }
            while pos > 0 {
                let (prev_id, prev_count) = top_ips[pos - 1];
                if count > prev_count
                    || (count == prev_count
                        && cmp_canonical_ip_lex(ip, clients.ip(prev_id)) == Ordering::Less)
                {
                    top_ips[pos] = top_ips[pos - 1];
                    pos -= 1;
                } else {
                    break;
                }
            }
            top_ips[pos] = (id, count);
        }

        std::array::from_fn(|i| {
            if i < top_len {
                let (id, count) = top_ips[i];
                (Some(clients.ip(id)), count)
            } else {
                (None, 0)
            }
        })
    }

    pub(super) fn select_top_slowest(
        stats: &mut [(u64, u64)],
        touched: &mut Vec<u32>,
        domains: &DomainInterner,
    ) -> TopSlowestBuf {
        // Store (id, count, sum_ms, avg_f64) so 99.5% of candidates can be filtered via
        // fast integer cross-multiplication without executing `f64` division.
        let mut top_slow = [(0u32, 0u64, 0u64, 0.0f64); DASHBOARD_TOP_LIMIT];
        let mut top_len = 0usize;

        for id in touched.drain(..) {
            let (count, sum_ms) = stats[id as usize];
            stats[id as usize] = (0, 0);
            if count <= 2 {
                continue;
            }

            if top_len == DASHBOARD_TOP_LIMIT {
                let (_, worst_count, worst_sum, _) = top_slow[DASHBOARD_TOP_LIMIT - 1];
                if u128::from(sum_ms) * u128::from(worst_count)
                    < u128::from(worst_sum) * u128::from(count)
                {
                    continue;
                }
            }

            let avg = sum_ms as f64 / count as f64;
            if top_len == DASHBOARD_TOP_LIMIT {
                let (worst_id, _, _, worst_avg) = top_slow[DASHBOARD_TOP_LIMIT - 1];
                match avg.partial_cmp(&worst_avg).unwrap_or(Ordering::Equal) {
                    Ordering::Less => continue,
                    Ordering::Equal if domains.name(id) >= domains.name(worst_id) => continue,
                    _ => {}
                }
            }

            let name = domains.name(id);
            let mut pos = top_len.min(DASHBOARD_TOP_LIMIT - 1);
            if top_len < DASHBOARD_TOP_LIMIT {
                top_len += 1;
            }
            while pos > 0 {
                let (prev_id, _, _, prev_avg) = top_slow[pos - 1];
                let better = match avg.partial_cmp(&prev_avg).unwrap_or(Ordering::Equal) {
                    Ordering::Greater => true,
                    Ordering::Equal => name < domains.name(prev_id),
                    Ordering::Less => false,
                };
                if better {
                    top_slow[pos] = top_slow[pos - 1];
                    pos -= 1;
                } else {
                    break;
                }
            }
            top_slow[pos] = (id, count, sum_ms, avg);
        }

        std::array::from_fn(|i| {
            if i < top_len {
                let (id, count, _, avg) = top_slow[i];
                (Some(Arc::clone(domains.arc(id))), count, avg)
            } else {
                (None, 0, 0.0)
            }
        })
    }

    pub(super) fn maybe_trim(&mut self, domain_slots: usize, client_slots: usize) {
        if domain_slots <= SCRATCH_SHRINK_TARGET {
            if self.domain_counts.capacity() > SCRATCH_SHRINK_THRESHOLD {
                let keep = domain_slots.min(self.domain_counts.len());
                self.domain_counts.truncate(keep);
                self.domain_counts.shrink_to(SCRATCH_SHRINK_TARGET);
                self.blocked_counts.truncate(keep.min(self.blocked_counts.len()));
                self.blocked_counts.shrink_to(SCRATCH_SHRINK_TARGET);
                self.slow_stats.truncate(keep.min(self.slow_stats.len()));
                self.slow_stats.shrink_to(SCRATCH_SHRINK_TARGET);
            }
            if self.touched_domains.capacity() > SCRATCH_SHRINK_THRESHOLD {
                self.touched_domains.shrink_to(SCRATCH_SHRINK_TARGET);
            }
            if self.touched_blocked.capacity() > SCRATCH_SHRINK_THRESHOLD {
                self.touched_blocked.shrink_to(SCRATCH_SHRINK_TARGET);
            }
            if self.touched_slow.capacity() > SCRATCH_SHRINK_THRESHOLD {
                self.touched_slow.shrink_to(SCRATCH_SHRINK_TARGET);
            }
        }
        if client_slots <= SCRATCH_SHRINK_TARGET {
            if self.client_counts.capacity() > SCRATCH_SHRINK_THRESHOLD {
                let keep = client_slots.min(self.client_counts.len());
                self.client_counts.truncate(keep);
                self.client_counts.shrink_to(SCRATCH_SHRINK_TARGET);
            }
            if self.touched_clients.capacity() > SCRATCH_SHRINK_THRESHOLD {
                self.touched_clients.shrink_to(SCRATCH_SHRINK_TARGET);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn max_allocated_capacity(&self) -> usize {
        self.domain_counts
            .capacity()
            .max(self.blocked_counts.capacity())
            .max(self.slow_stats.capacity())
            .max(self.client_counts.capacity())
            .max(self.touched_domains.capacity())
            .max(self.touched_clients.capacity())
    }
}

pub(super) fn build_domain_entries(items: TopDomainsBuf) -> Vec<DnsStatEntry> {
    let len = items.iter().take_while(|(k, _)| k.is_some()).count();
    let mut out = Vec::with_capacity(len);
    for (name, count) in items {
        let Some(name) = name else { break };
        out.push(DnsStatEntry {
            name: name.to_string(),
            count: to_usize(count),
            value: None,
        });
    }
    out
}

pub(super) fn build_client_entries(items: TopClientsBuf) -> Vec<DnsStatEntry> {
    let len = items.iter().take_while(|(k, _)| k.is_some()).count();
    let mut out = Vec::with_capacity(len);
    for (ip, count) in items {
        let Some(ip) = ip else { break };
        out.push(DnsStatEntry {
            name: clean_ip_string(&ip),
            count: to_usize(count),
            value: None,
        });
    }
    out
}

pub(super) fn build_slowest_entries(items: TopSlowestBuf) -> Vec<DnsStatEntry> {
    let len = items.iter().take_while(|(k, _, _)| k.is_some()).count();
    let mut out = Vec::with_capacity(len);
    for (name, count, avg) in items {
        let Some(name) = name else { break };
        out.push(DnsStatEntry {
            name: name.to_string(),
            count: to_usize(count),
            value: Some(avg),
        });
    }
    out
}
