use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use landscape_common::system::metric::dns::{
    DnsLatencyBand, DnsLightweightSummaryResponse, DnsLiveDashboard, DnsMetric, DnsMetricEvent,
    DnsMinutePoint, DnsOutcome, DnsSummaryResponse,
};

#[cfg(test)]
use super::bucket::minute_end;
use super::bucket::{DnsCounters, DnsQueryKind, MINUTE_MS, minute_start, to_usize};
use super::dashboard::{
    ReadScratch, SCRATCH_SHRINK_TARGET, build_client_entries, build_domain_entries,
    build_slowest_entries,
};
use super::interner::{ClientInterner, DomainInterner, INTERNER_RECLAIM_CAP};
use super::latency::CompactLatency;
use super::ranking::{
    CompactIdMap, CountEntry, SlowEntry, cmp_client_counts, cmp_domain_counts, cmp_slow_entries,
};

/// Recent in-memory window shared by the homepage summary and the live dashboard.
pub(crate) const DNS_RECENT_WINDOW_SECS: u64 = 5 * 60;

const FAST_FLOW_SLOTS: usize = 64;

fn read_or_recover<'a, T>(lock: &'a RwLock<T>) -> RwLockReadGuard<'a, T> {
    lock.read().unwrap_or_else(|poisoned| {
        tracing::error!("dns recent window lock poisoned; recovering the inner state");
        poisoned.into_inner()
    })
}

fn write_or_recover<'a, T>(lock: &'a RwLock<T>) -> RwLockWriteGuard<'a, T> {
    lock.write().unwrap_or_else(|poisoned| {
        tracing::error!("dns recent window lock poisoned; recovering the inner state");
        poisoned.into_inner()
    })
}

fn lock_or_recover<T>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) struct DnsMinuteBucket {
    pub(super) flow_id: u32,
    pub(super) counts: DnsCounters,
    pub(super) latency: CompactLatency,
    pub(super) top_domains: CompactIdMap<CountEntry>,
    pub(super) top_clients: CompactIdMap<CountEntry>,
    pub(super) top_blocked: CompactIdMap<CountEntry>,
    pub(super) slowest: CompactIdMap<SlowEntry>,
}

impl DnsMinuteBucket {
    fn new(flow_id: u32) -> Self {
        Self {
            flow_id,
            counts: DnsCounters::default(),
            latency: CompactLatency::default(),
            top_domains: CompactIdMap::default(),
            top_clients: CompactIdMap::default(),
            top_blocked: CompactIdMap::default(),
            slowest: CompactIdMap::default(),
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn ingest_raw(
        &mut self,
        domains: &mut DomainInterner,
        clients: &mut ClientInterner,
        evict_buf: &mut Vec<u32>,
        domain_id: u32,
        client_id: u32,
        query_kind: DnsQueryKind,
        status: DnsOutcome,
        duration_ms: u32,
    ) {
        self.counts.record_raw(status, query_kind);

        // Caller holds a +1 pin on `domain_id` and `client_id` throughout `ingest_raw`,
        // so even if compaction evicts an ID from one map, it stays valid for later maps.
        {
            let mut inserted = false;
            evict_buf.clear();
            self.top_domains.upsert(
                domain_id,
                |id| CountEntry { id, count: 1 },
                |e| e.count = e.count.saturating_add(1),
                |_| inserted = true,
                |id| evict_buf.push(id),
                |a, b| cmp_domain_counts(domains, a, b),
            );
            if inserted {
                domains.inc_ref(domain_id);
            }
            for id in evict_buf.drain(..) {
                domains.dec_ref(id);
            }
        }

        {
            let mut inserted = false;
            self.top_clients.upsert(
                client_id,
                |id| CountEntry { id, count: 1 },
                |e| e.count = e.count.saturating_add(1),
                |_| inserted = true,
                |id| evict_buf.push(id),
                |a, b| cmp_client_counts(clients, a, b),
            );
            if inserted {
                clients.inc_ref(client_id);
            }
            for id in evict_buf.drain(..) {
                clients.dec_ref(id);
            }
        }

        if status == DnsOutcome::Block {
            let mut inserted = false;
            self.top_blocked.upsert(
                domain_id,
                |id| CountEntry { id, count: 1 },
                |e| e.count = e.count.saturating_add(1),
                |_| inserted = true,
                |id| evict_buf.push(id),
                |a, b| cmp_domain_counts(domains, a, b),
            );
            if inserted {
                domains.inc_ref(domain_id);
            }
            for id in evict_buf.drain(..) {
                domains.dec_ref(id);
            }
        }

        if matches!(status, DnsOutcome::Normal | DnsOutcome::NxDomain) {
            self.latency.record_ms(duration_ms);
            let dur = u64::from(duration_ms);
            let mut inserted = false;
            self.slowest.upsert(
                domain_id,
                |id| SlowEntry { sum_ms: dur, id, count: 1 },
                |e| {
                    e.count = e.count.saturating_add(1);
                    e.sum_ms = e.sum_ms.saturating_add(dur);
                },
                |_| inserted = true,
                |id| evict_buf.push(id),
                |a, b| cmp_slow_entries(domains, a, b),
            );
            if inserted {
                domains.inc_ref(domain_id);
            }
            for id in evict_buf.drain(..) {
                domains.dec_ref(id);
            }
        }
    }

    fn release_refs(&self, domains: &mut DomainInterner, clients: &mut ClientInterner) {
        for entry in self.top_domains.entries() {
            domains.dec_ref(entry.id);
        }
        for entry in self.top_blocked.entries() {
            domains.dec_ref(entry.id);
        }
        for entry in self.slowest.entries() {
            domains.dec_ref(entry.id);
        }
        for entry in self.top_clients.entries() {
            clients.dec_ref(entry.id);
        }
    }
}

struct MinuteFrame {
    minute_start: u64,
    /// Fast O(1) 1-based index (`idx + 1`, `0` = absent) for `flow_id < 64`.
    /// Stored as `usize` so arbitrary `u32` flow counts can never truncate or alias.
    fast_flows: [usize; FAST_FLOW_SLOTS],
    flows: Vec<DnsMinuteBucket>,
}

impl MinuteFrame {
    fn new(minute_start: u64) -> Self {
        Self {
            minute_start,
            fast_flows: [0usize; FAST_FLOW_SLOTS],
            flows: Vec::new(),
        }
    }

    #[inline]
    fn bucket_mut(&mut self, flow_id: u32) -> &mut DnsMinuteBucket {
        let flow_idx = flow_id as usize;
        if flow_idx < FAST_FLOW_SLOTS {
            let raw = self.fast_flows[flow_idx];
            if raw != 0 {
                return &mut self.flows[raw - 1];
            }
            let idx = self.flows.len();
            self.flows.push(DnsMinuteBucket::new(flow_id));
            self.fast_flows[flow_idx] = idx + 1;
            return &mut self.flows[idx];
        }

        if let Some(idx) = self.flows.iter().position(|b| b.flow_id == flow_id) {
            return &mut self.flows[idx];
        }
        let idx = self.flows.len();
        self.flows.push(DnsMinuteBucket::new(flow_id));
        &mut self.flows[idx]
    }

    #[inline]
    fn get_flow(&self, flow_id: u32) -> Option<&DnsMinuteBucket> {
        let flow_idx = flow_id as usize;
        if flow_idx < FAST_FLOW_SLOTS {
            let raw = self.fast_flows[flow_idx];
            return if raw == 0 { None } else { Some(&self.flows[raw - 1]) };
        }
        self.flows.iter().find(|b| b.flow_id == flow_id)
    }

    fn release_refs(&self, domains: &mut DomainInterner, clients: &mut ClientInterner) {
        for bucket in &self.flows {
            bucket.release_refs(domains, clients);
        }
    }
}

#[derive(Default)]
struct WindowState {
    frames: VecDeque<MinuteFrame>,
    domains: DomainInterner,
    clients: ClientInterner,
    evict_buf: Vec<u32>,
}

impl WindowState {
    #[inline]
    fn frame_mut(&mut self, bucket_start: u64) -> &mut MinuteFrame {
        if let Some(idx) = self.frames.iter().rposition(|f| f.minute_start <= bucket_start) {
            if self.frames[idx].minute_start == bucket_start {
                return &mut self.frames[idx];
            }
            let insert_at = idx + 1;
            self.frames.insert(insert_at, MinuteFrame::new(bucket_start));
            return &mut self.frames[insert_at];
        }
        self.frames.push_front(MinuteFrame::new(bucket_start));
        &mut self.frames[0]
    }

    /// Evicts expired frames and reclaims oversized high-water interner allocations.
    /// Returns `Some((domain_slots, client_slots))` if interner slot bounds shrank.
    fn evict_before(&mut self, window_start: u64) -> Option<(usize, usize)> {
        let mut evicted_any = false;
        while let Some(front) = self.frames.front() {
            if front.minute_start < window_start {
                let expired = self.frames.pop_front().expect("checked non-empty");
                expired.release_refs(&mut self.domains, &mut self.clients);
                evicted_any = true;
            } else {
                break;
            }
        }
        if evicted_any && self.maybe_reclaim_interners() {
            Some((self.domains.slot_len(), self.clients.slot_len()))
        } else {
            None
        }
    }

    fn maybe_reclaim_interners(&mut self) -> bool {
        if self.frames.is_empty() {
            let mut shrank = self.domains.reset_if_oversized();
            shrank |= self.clients.reset_if_oversized();
            if self.evict_buf.capacity() > INTERNER_RECLAIM_CAP {
                self.evict_buf = Vec::new();
            }
            return shrank;
        }

        let mut shrank = false;
        if self.domains.needs_active_compaction() {
            let mut next_domains = DomainInterner::default();
            let mut remap = vec![u32::MAX; self.domains.slot_len()];
            let old_domains = &self.domains;
            let mut map_domain = |old_id: u32| -> u32 {
                let mapped = remap[old_id as usize];
                if mapped != u32::MAX {
                    next_domains.inc_ref(mapped);
                    mapped
                } else {
                    let next_id = next_domains.alloc_pinned(Arc::clone(old_domains.arc(old_id)));
                    remap[old_id as usize] = next_id;
                    next_id
                }
            };
            for frame in &mut self.frames {
                for bucket in &mut frame.flows {
                    bucket.top_domains.remap_ids(&mut map_domain);
                    bucket.top_blocked.remap_ids(&mut map_domain);
                    bucket.slowest.remap_ids(&mut map_domain);
                }
            }
            self.domains = next_domains;
            shrank = true;
        }

        if self.clients.needs_active_compaction() {
            let mut next_clients = ClientInterner::default();
            let mut remap = vec![u32::MAX; self.clients.slot_len()];
            let old_clients = &self.clients;
            let mut map_client = |old_id: u32| -> u32 {
                let mapped = remap[old_id as usize];
                if mapped != u32::MAX {
                    next_clients.inc_ref(mapped);
                    mapped
                } else {
                    let next_id = next_clients.alloc_pinned_canonical(old_clients.ip(old_id));
                    remap[old_id as usize] = next_id;
                    next_id
                }
            };
            for frame in &mut self.frames {
                for bucket in &mut frame.flows {
                    bucket.top_clients.remap_ids(&mut map_client);
                }
            }
            self.clients = next_clients;
            shrank = true;
        }

        shrank
    }

    #[inline]
    fn ingest_event(&mut self, event: &DnsMetricEvent, window_start: u64) {
        let bucket_start = minute_start(event.report_time);
        if bucket_start < window_start {
            return;
        }
        let domain_id = self.domains.pin_arc(&event.domain);
        let client_id = self.clients.pin_ip(event.src_ip);
        let query_type: &'static str = event.query_type.into();
        let query_kind = DnsQueryKind::from_str(query_type);

        let frame_idx = self.ensure_frame_index(bucket_start);
        self.frames[frame_idx].bucket_mut(event.flow_id).ingest_raw(
            &mut self.domains,
            &mut self.clients,
            &mut self.evict_buf,
            domain_id,
            client_id,
            query_kind,
            event.status,
            event.duration_ms,
        );

        self.domains.dec_ref(domain_id);
        self.clients.dec_ref(client_id);
    }

    fn ingest_metric(&mut self, metric: &DnsMetric, window_start: u64) {
        let bucket_start = minute_start(metric.report_time);
        if bucket_start < window_start {
            return;
        }
        let domain_id = self.domains.pin_str(&metric.domain);
        let client_id = self.clients.pin_ip(metric.src_ip);
        let query_kind = DnsQueryKind::from_str(&metric.query_type);

        let frame_idx = self.ensure_frame_index(bucket_start);
        self.frames[frame_idx].bucket_mut(metric.flow_id).ingest_raw(
            &mut self.domains,
            &mut self.clients,
            &mut self.evict_buf,
            domain_id,
            client_id,
            query_kind,
            metric.status,
            metric.duration_ms,
        );

        self.domains.dec_ref(domain_id);
        self.clients.dec_ref(client_id);
    }

    #[inline]
    fn ensure_frame_index(&mut self, bucket_start: u64) -> usize {
        if let Some(back_idx) = self.frames.len().checked_sub(1)
            && self.frames[back_idx].minute_start == bucket_start
        {
            return back_idx;
        }
        let _ = self.frame_mut(bucket_start);
        self.frames
            .iter()
            .rposition(|f| f.minute_start == bucket_start)
            .expect("frame just inserted")
    }
}

/// DNS 最近 5 分钟预聚合窗口。
///
/// 以 (flow_id × 分钟) 桶滚动维护计数与 duration 分位数 sketch。
/// 数据流约定:窗口是纯内存实时结构,唯一数据源是采集方向(worker ingest);
/// 数据不落库(驱逐即丢弃,无 shutdown drain),查询也不与 DB 桶合并,重启后为空。
/// 查询区间必须落在窗口覆盖范围内 [minute_start(now-5min), minute_end(now)),
/// 由引擎侧(range 全覆盖判定)保证。
#[derive(Clone, Default)]
pub(crate) struct DnsRecentWindow {
    inner: Arc<RwLock<WindowState>>,
    scratch_pool: Arc<Mutex<Vec<ReadScratch>>>,
}

impl DnsRecentWindow {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn cutoff(now_ms: u64) -> u64 {
        now_ms.saturating_sub(DNS_RECENT_WINDOW_SECS * 1000)
    }

    /// 窗口数据下界(分钟对齐):保留该值所在分钟及之后的所有分钟桶。
    #[inline]
    fn window_start(now_ms: u64) -> u64 {
        minute_start(Self::cutoff(now_ms))
    }

    fn with_scratch<R>(&self, f: impl FnOnce(&mut ReadScratch) -> R) -> R {
        let mut scratch = lock_or_recover(&self.scratch_pool).pop().unwrap_or_default();
        let result = f(&mut scratch);
        let mut pool = lock_or_recover(&self.scratch_pool);
        if pool.len() < 2 {
            pool.push(scratch);
        }
        result
    }

    fn trim_pooled_scratches(&self, domain_slots: usize, client_slots: usize) {
        if domain_slots <= SCRATCH_SHRINK_TARGET || client_slots <= SCRATCH_SHRINK_TARGET {
            let mut pool = lock_or_recover(&self.scratch_pool);
            for scratch in pool.iter_mut() {
                scratch.maybe_trim(domain_slots, client_slots);
            }
        }
    }

    /// Batch-ingest live `DnsMetricEvent`s directly from their compact `Arc<str>`,
    /// `RecordType`, and `IpAddr` fields without constructing `DnsMetric` strings.
    pub(crate) fn ingest_events(&self, events: &[DnsMetricEvent], now_ms: u64) {
        if events.is_empty() {
            return;
        }
        let window_start = Self::window_start(now_ms);
        if events.iter().all(|event| minute_start(event.report_time) < window_start) {
            self.evict_expired(now_ms);
            return;
        }

        let shrank_slots = {
            let mut state = write_or_recover(&self.inner);
            for event in events {
                state.ingest_event(event, window_start);
            }
            state.evict_before(window_start)
        };
        if let Some((dom_slots, cli_slots)) = shrank_slots {
            self.trim_pooled_scratches(dom_slots, cli_slots);
        }
    }

    /// Reclaims expired minute frames and oversized high-water buffers when traffic subsides.
    pub(crate) fn evict_expired(&self, now_ms: u64) {
        let window_start = Self::window_start(now_ms);
        let needs_evict = read_or_recover(&self.inner)
            .frames
            .front()
            .is_some_and(|front| front.minute_start < window_start);
        if needs_evict {
            let shrank_slots = write_or_recover(&self.inner).evict_before(window_start);
            if let Some((dom_slots, cli_slots)) = shrank_slots {
                self.trim_pooled_scratches(dom_slots, cli_slots);
            }
        }
    }

    /// 将一条 DNS 指标归入对应 (flow_id, 分钟) 桶;其分钟桶完全落在窗口外时直接丢弃。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn ingest(&self, metric: &DnsMetric, now_ms: u64) {
        let bucket_start = minute_start(metric.report_time);
        let window_start = Self::window_start(now_ms);
        if bucket_start < window_start {
            return;
        }
        let shrank_slots = {
            let mut state = write_or_recover(&self.inner);
            state.ingest_metric(metric, window_start);
            state.evict_before(window_start)
        };
        if let Some((dom_slots, cli_slots)) = shrank_slots {
            self.trim_pooled_scratches(dom_slots, cli_slots);
        }
    }

    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        read_or_recover(&self.inner).frames.iter().map(|f| f.flows.len()).sum()
    }

    /// 按显式区间 `[start_ms, end_ms)` 聚合窗口内分钟桶(分钟粒度),支持 flow 过滤。
    ///
    /// 调用方必须传入分钟对齐的边界(`minute_start`/`minute_end` 对齐),
    /// 与 SQL 回退路径(`report_time >= start AND report_time < end`)语义一致。
    pub(crate) fn lightweight_summary_range(
        &self,
        start_ms: u64,
        end_ms: u64,
        flow_id: Option<u32>,
    ) -> DnsLightweightSummaryResponse {
        self.with_scratch(|scratch| {
            let mut counts = DnsCounters::default();
            let mut total_samples = 0u64;
            let mut max_exact_ms = 0usize;
            let mut has_large = false;

            let (dom_slots, cli_slots) = {
                let state = read_or_recover(&self.inner);
                for frame in &state.frames {
                    if frame.minute_start.saturating_add(MINUTE_MS) <= start_ms {
                        continue;
                    }
                    if frame.minute_start >= end_ms {
                        break;
                    }
                    match flow_id {
                        Some(id) => {
                            if let Some(bucket) = frame.get_flow(id) {
                                counts.merge(&bucket.counts);
                                scratch.add_bucket_latency(
                                    &bucket.latency,
                                    &mut total_samples,
                                    &mut max_exact_ms,
                                    &mut has_large,
                                );
                            }
                        }
                        None => {
                            for bucket in &frame.flows {
                                counts.merge(&bucket.counts);
                                scratch.add_bucket_latency(
                                    &bucket.latency,
                                    &mut total_samples,
                                    &mut max_exact_ms,
                                    &mut has_large,
                                );
                            }
                        }
                    }
                }
                (state.domains.slot_len(), state.clients.slot_len())
            };

            let lat = scratch.finish_latency(total_samples, max_exact_ms, has_large);
            scratch.maybe_trim(dom_slots, cli_slots);
            DnsLightweightSummaryResponse {
                total_queries: to_usize(counts.total_queries),
                total_effective_queries: to_usize(counts.total_effective_queries),
                cache_hit_count: to_usize(counts.cache_hit_count),
                hit_count_v4: to_usize(counts.hit_count_v4),
                hit_count_v6: to_usize(counts.hit_count_v6),
                hit_count_other: to_usize(counts.hit_count_other),
                total_v4: to_usize(counts.total_v4),
                total_v6: to_usize(counts.total_v6),
                total_other: to_usize(counts.total_other),
                block_count: to_usize(counts.block_count),
                filter_count: to_usize(counts.filter_count),
                nxdomain_count: to_usize(counts.nxdomain_count),
                error_count: to_usize(counts.error_count),
                avg_duration_ms: lat.avg_ms,
                p50_duration_ms: lat.p50_ms,
                p95_duration_ms: lat.p95_ms,
                p99_duration_ms: lat.p99_ms,
                max_duration_ms: lat.max_ms,
            }
        })
    }

    pub(crate) fn dashboard(&self, now_ms: u64, flow: Option<u32>) -> DnsLiveDashboard {
        let start = Self::window_start(now_ms);
        let current = minute_start(now_ms);
        let minute_len = ((current - start) / MINUTE_MS) as usize + 1;
        let mut minutes: Vec<DnsMinutePoint> = (0..minute_len)
            .map(|idx| DnsMinutePoint {
                start_ms: start + (idx as u64) * MINUTE_MS,
                queries: 0,
                hits: 0,
                blocks: 0,
                errors: 0,
            })
            .collect();

        self.with_scratch(|scratch| {
            let mut counts = DnsCounters::default();
            let mut total_samples = 0u64;
            let mut max_exact_ms = 0usize;
            let mut has_large = false;

            let (
                top_domains_raw,
                top_blocked_raw,
                top_clients_raw,
                slowest_raw,
                dom_slots,
                cli_slots,
            ) = {
                let state = read_or_recover(&self.inner);
                let dom_slots = state.domains.slot_len();
                let cli_slots = state.clients.slot_len();
                scratch.prepare_ranking(dom_slots, cli_slots);

                for frame in &state.frames {
                    if frame.minute_start < start {
                        continue;
                    }
                    if frame.minute_start > current {
                        break;
                    }
                    let point = &mut minutes[((frame.minute_start - start) / MINUTE_MS) as usize];
                    match flow {
                        Some(id) => {
                            if let Some(bucket) = frame.get_flow(id) {
                                let c = &bucket.counts;
                                point.queries += c.total_queries;
                                point.hits += c.cache_hit_count;
                                point.blocks += c.block_count;
                                point.errors += c.error_count;
                                counts.merge(c);
                                scratch.add_bucket_latency(
                                    &bucket.latency,
                                    &mut total_samples,
                                    &mut max_exact_ms,
                                    &mut has_large,
                                );
                                scratch.add_bucket_rankings(bucket);
                            }
                        }
                        None => {
                            for bucket in &frame.flows {
                                let c = &bucket.counts;
                                point.queries += c.total_queries;
                                point.hits += c.cache_hit_count;
                                point.blocks += c.block_count;
                                point.errors += c.error_count;
                                counts.merge(c);
                                scratch.add_bucket_latency(
                                    &bucket.latency,
                                    &mut total_samples,
                                    &mut max_exact_ms,
                                    &mut has_large,
                                );
                                scratch.add_bucket_rankings(bucket);
                            }
                        }
                    }
                }

                let top_domains_raw = ReadScratch::select_top_domains(
                    &mut scratch.domain_counts,
                    &mut scratch.touched_domains,
                    &state.domains,
                );
                let top_blocked_raw = ReadScratch::select_top_domains(
                    &mut scratch.blocked_counts,
                    &mut scratch.touched_blocked,
                    &state.domains,
                );
                let top_clients_raw = ReadScratch::select_top_clients(
                    &mut scratch.client_counts,
                    &mut scratch.touched_clients,
                    &state.clients,
                );
                let slowest_raw = ReadScratch::select_top_slowest(
                    &mut scratch.slow_stats,
                    &mut scratch.touched_slow,
                    &state.domains,
                );
                (
                    top_domains_raw,
                    top_blocked_raw,
                    top_clients_raw,
                    slowest_raw,
                    dom_slots,
                    cli_slots,
                )
            };

            let lat = scratch.finish_latency(total_samples, max_exact_ms, has_large);
            scratch.maybe_trim(dom_slots, cli_slots);

            let latency = vec![
                DnsLatencyBand { upper_ms: Some(10), count: lat.bands[0] },
                DnsLatencyBand { upper_ms: Some(50), count: lat.bands[1] },
                DnsLatencyBand { upper_ms: Some(100), count: lat.bands[2] },
                DnsLatencyBand { upper_ms: Some(500), count: lat.bands[3] },
                DnsLatencyBand { upper_ms: Some(1000), count: lat.bands[4] },
                DnsLatencyBand { upper_ms: None, count: lat.bands[5] },
            ];

            let summary = DnsSummaryResponse {
                total_queries: to_usize(counts.total_queries),
                total_effective_queries: to_usize(counts.total_effective_queries),
                cache_hit_count: to_usize(counts.cache_hit_count),
                hit_count_v4: to_usize(counts.hit_count_v4),
                hit_count_v6: to_usize(counts.hit_count_v6),
                hit_count_other: to_usize(counts.hit_count_other),
                total_v4: to_usize(counts.total_v4),
                total_v6: to_usize(counts.total_v6),
                total_other: to_usize(counts.total_other),
                block_count: to_usize(counts.block_count),
                filter_count: to_usize(counts.filter_count),
                nxdomain_count: to_usize(counts.nxdomain_count),
                error_count: to_usize(counts.error_count),
                avg_duration_ms: lat.avg_ms,
                p50_duration_ms: lat.p50_ms,
                p95_duration_ms: lat.p95_ms,
                p99_duration_ms: lat.p99_ms,
                max_duration_ms: lat.max_ms,
                top_clients: build_client_entries(top_clients_raw),
                top_domains: build_domain_entries(top_domains_raw),
                top_blocked: build_domain_entries(top_blocked_raw),
                slowest_domains: build_slowest_entries(slowest_raw),
            };

            DnsLiveDashboard { summary, minutes, latency }
        })
    }

    #[cfg(test)]
    pub(crate) fn lightweight_summary(&self, now_ms: u64) -> DnsLightweightSummaryResponse {
        self.lightweight_summary_range(minute_start(Self::cutoff(now_ms)), minute_end(now_ms), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::dashboard::SCRATCH_SHRINK_THRESHOLD;
    use crate::dns::interner::INTERNER_RECLAIM_CAP;
    use crate::dns::ranking::RANK_CANDIDATES;
    use hdrhistogram::Histogram;
    use std::net::{IpAddr, Ipv4Addr};

    fn dns_metric(
        flow_id: u32,
        report_time: u64,
        query_type: &str,
        status: DnsOutcome,
        duration_ms: u32,
    ) -> DnsMetric {
        DnsMetric {
            flow_id,
            domain: "example.com".to_string(),
            query_type: query_type.to_string(),
            response_code: "NOERROR".to_string(),
            status,
            report_time,
            duration_ms,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            answers: Vec::new(),
        }
    }

    const NOW_MS: u64 = 100_000_000_000;

    #[test]
    fn dashboard_uses_one_window_for_rankings_latency_and_minute_counts() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);
        for duration in [10, 50, 1001] {
            window.ingest(
                &dns_metric(1, minute - MINUTE_MS, "A", DnsOutcome::Normal, duration),
                NOW_MS,
            );
        }
        window.ingest(&dns_metric(1, minute, "A", DnsOutcome::Block, 8), NOW_MS);
        window.ingest(&dns_metric(2, minute, "A", DnsOutcome::Hit, 8), NOW_MS);
        let live = window.dashboard(NOW_MS, Some(1));
        assert_eq!(live.summary.total_queries, 4);
        assert_eq!(live.summary.top_domains[0].count, 4);
        assert_eq!(live.summary.top_clients[0].name, "127.0.0.1");
        assert_eq!(live.summary.top_blocked[0].count, 1);
        assert_eq!(live.summary.slowest_domains[0].count, 3);
        assert_eq!(
            live.minutes.iter().map(|point| point.queries).collect::<Vec<_>>(),
            vec![0, 0, 0, 0, 3, 1]
        );
        assert_eq!(
            live.latency.iter().map(|band| band.count).collect::<Vec<_>>(),
            vec![1, 1, 0, 0, 0, 1]
        );
        assert_eq!(window.dashboard(NOW_MS, None).summary.total_queries, 5);
        assert!(window.dashboard(NOW_MS + 7 * MINUTE_MS, None).summary.top_domains.is_empty());
    }

    #[test]
    fn high_cardinality_compaction_keeps_hot_keys_and_exact_totals() {
        let window = DnsRecentWindow::new();
        let mut event = dns_metric(1, NOW_MS, "A", DnsOutcome::Block, 0);
        for _ in 0..10 {
            window.ingest(&event, NOW_MS);
        }
        for i in 0..2 * RANK_CANDIDATES {
            event.domain = format!("key-{i}");
            window.ingest(&event, NOW_MS);
        }
        let data = window.dashboard(NOW_MS, None);
        assert_eq!(data.summary.total_queries, 10 + 2 * RANK_CANDIDATES);
        assert_eq!(data.summary.top_blocked[0].count, 10);
        assert_eq!(
            read_or_recover(&window.inner).frames[0].flows[0].top_domains.len(),
            RANK_CANDIDATES
        );
    }

    #[test]
    fn counts_and_effective_semantics_match_sql() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute + 1, "A", DnsOutcome::Normal, 10), NOW_MS);
        window.ingest(&dns_metric(1, minute + 2, "A", DnsOutcome::Hit, 20), NOW_MS);
        window.ingest(&dns_metric(1, minute + 3, "AAAA", DnsOutcome::Normal, 30), NOW_MS);
        window.ingest(&dns_metric(1, minute + 4, "TXT", DnsOutcome::Block, 40), NOW_MS);
        window.ingest(&dns_metric(1, minute + 5, "A", DnsOutcome::NxDomain, 50), NOW_MS);
        window.ingest(&dns_metric(1, minute + 6, "AAAA", DnsOutcome::Local, 60), NOW_MS);
        window.ingest(&dns_metric(1, minute + 7, "A", DnsOutcome::Error, 70), NOW_MS);
        window.ingest(&dns_metric(1, minute + 8, "A", DnsOutcome::Filter, 80), NOW_MS);

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 8);
        assert_eq!(summary.cache_hit_count, 1);
        assert_eq!(summary.total_effective_queries, 5);
        assert_eq!(summary.total_v4, 3);
        assert_eq!(summary.hit_count_v4, 1);
        assert_eq!(summary.total_v6, 2);
        assert_eq!(summary.total_other, 0);
        assert_eq!(summary.block_count, 1);
        assert_eq!(summary.filter_count, 1);
        assert_eq!(summary.nxdomain_count, 1);
        assert_eq!(summary.error_count, 1);
    }

    #[test]
    fn latency_excludes_block_filter_error_local_hit() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute + 1, "A", DnsOutcome::Normal, 100), NOW_MS);
        window.ingest(&dns_metric(1, minute + 2, "A", DnsOutcome::Normal, 200), NOW_MS);
        window.ingest(&dns_metric(1, minute + 3, "A", DnsOutcome::NxDomain, 300), NOW_MS);
        window.ingest(&dns_metric(1, minute + 4, "A", DnsOutcome::Block, 1), NOW_MS);
        window.ingest(&dns_metric(1, minute + 5, "A", DnsOutcome::Filter, 1), NOW_MS);
        window.ingest(&dns_metric(1, minute + 6, "A", DnsOutcome::Error, 1), NOW_MS);
        window.ingest(&dns_metric(1, minute + 7, "A", DnsOutcome::Local, 1), NOW_MS);
        window.ingest(&dns_metric(1, minute + 8, "A", DnsOutcome::Hit, 1), NOW_MS);

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.avg_duration_ms, 200.0);
        assert_eq!(summary.p50_duration_ms, 200.0);
        assert_eq!(summary.max_duration_ms, 300.0);
        assert_eq!(summary.total_queries, 8);
    }

    #[test]
    fn expired_minutes_are_dropped() {
        let window = DnsRecentWindow::new();
        let window_start = minute_start(NOW_MS - DNS_RECENT_WINDOW_SECS * 1000);
        window.ingest(
            &dns_metric(1, window_start - MINUTE_MS + 1, "A", DnsOutcome::Normal, 10),
            NOW_MS,
        );
        window.ingest(&dns_metric(1, window_start + 1, "A", DnsOutcome::Normal, 20), NOW_MS);

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 1);
    }

    #[test]
    fn window_keeps_five_minutes_plus_boundary_minute() {
        let window = DnsRecentWindow::new();
        let current_minute = minute_start(NOW_MS);
        for offset in 0..7 {
            let start = current_minute - offset * MINUTE_MS;
            window.ingest(&dns_metric(1, start + 1, "A", DnsOutcome::Normal, 10), NOW_MS);
        }

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 6);
    }

    #[test]
    fn empty_window_returns_zeroes() {
        let window = DnsRecentWindow::new();
        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 0);
        assert_eq!(summary.avg_duration_ms, 0.0);
        assert_eq!(summary.p99_duration_ms, 0.0);
        assert_eq!(summary.max_duration_ms, 0.0);
    }

    #[test]
    fn out_of_order_within_same_minute_lands_in_same_bucket() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute + 40, "A", DnsOutcome::Normal, 40), NOW_MS);
        window.ingest(&dns_metric(1, minute + 10, "A", DnsOutcome::Normal, 10), NOW_MS);
        window.ingest(&dns_metric(1, minute + 25, "A", DnsOutcome::Normal, 25), NOW_MS);

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 3);
        assert_eq!(summary.avg_duration_ms, 25.0);
    }

    #[test]
    fn out_of_order_previous_minute_creates_missing_bucket() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute + 30, "A", DnsOutcome::Normal, 30), NOW_MS);
        window.ingest(&dns_metric(1, minute - MINUTE_MS + 20, "A", DnsOutcome::Normal, 20), NOW_MS);
        window.ingest(&dns_metric(1, minute + 10, "A", DnsOutcome::Normal, 10), NOW_MS);

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 3);
        assert_eq!(summary.p50_duration_ms, 20.0);
    }

    #[test]
    fn out_of_order_older_bucket_stays_before_existing_buckets() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute, "A", DnsOutcome::Normal, 30), NOW_MS);
        window.ingest(&dns_metric(1, minute - 2 * MINUTE_MS, "A", DnsOutcome::Normal, 10), NOW_MS);
        window.ingest(&dns_metric(1, minute - MINUTE_MS, "A", DnsOutcome::Normal, 20), NOW_MS);
        window.ingest(
            &dns_metric(1, minute - 2 * MINUTE_MS + 1, "A", DnsOutcome::Normal, 10),
            NOW_MS,
        );

        let state = window.inner.read().expect("dns recent window poisoned");
        let starts: Vec<_> = state.frames.iter().map(|frame| frame.minute_start).collect();
        assert_eq!(starts, vec![minute - 2 * MINUTE_MS, minute - MINUTE_MS, minute]);
        assert_eq!(state.frames[0].flows[0].counts.total_queries, 2);
    }

    #[test]
    fn range_summary_filters_by_start_and_end() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute - MINUTE_MS + 10, "A", DnsOutcome::Normal, 10), NOW_MS);
        window.ingest(&dns_metric(1, minute + 10, "A", DnsOutcome::Normal, 20), NOW_MS);
        window.ingest(&dns_metric(1, minute + MINUTE_MS + 10, "A", DnsOutcome::Normal, 30), NOW_MS);

        let summary = window.lightweight_summary_range(minute, minute + MINUTE_MS, None);
        assert_eq!(summary.total_queries, 1);
        assert_eq!(summary.avg_duration_ms, 20.0);

        let summary =
            window.lightweight_summary_range(minute - MINUTE_MS, NOW_MS + MINUTE_MS, None);
        assert_eq!(summary.total_queries, 3);
    }

    #[test]
    fn metric_before_window_start_is_ignored() {
        let window = DnsRecentWindow::new();
        let window_start = minute_start(NOW_MS - DNS_RECENT_WINDOW_SECS * 1000);
        window.ingest(&dns_metric(1, window_start - 1, "A", DnsOutcome::Normal, 10), NOW_MS);

        let summary = window.lightweight_summary(NOW_MS);
        assert_eq!(summary.total_queries, 0);
    }

    #[test]
    fn different_flows_keep_separate_minute_buckets() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        window.ingest(&dns_metric(1, minute + 10, "A", DnsOutcome::Normal, 10), NOW_MS);
        window.ingest(&dns_metric(2, minute + 20, "A", DnsOutcome::Normal, 20), NOW_MS);
        window.ingest(&dns_metric(1, minute + 30, "A", DnsOutcome::Normal, 30), NOW_MS);

        assert_eq!(window.bucket_count(), 2, "two flows in the same minute produce two buckets");
        {
            let state = window.inner.read().expect("dns recent window poisoned");
            let flows: Vec<_> = state.frames[0].flows.iter().map(|bucket| bucket.flow_id).collect();
            assert_eq!(flows, vec![1, 2]);
        }

        let summary = window.lightweight_summary_range(minute, minute + MINUTE_MS, Some(1));
        assert_eq!(summary.total_queries, 2);
        assert_eq!(summary.avg_duration_ms, 20.0);

        let flow_two = window.lightweight_summary_range(minute, minute + MINUTE_MS, Some(2));
        assert_eq!(flow_two.total_queries, 1);

        let all = window.lightweight_summary_range(minute, minute + MINUTE_MS, None);
        assert_eq!(all.total_queries, 3);
    }

    #[test]
    fn slowest_compaction_preserves_fractional_average_order() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        // Slower fractional average: 3 queries totaling 29ms -> 9.667ms (integer 29/3 == 9).
        for dur in [10, 10, 9] {
            let mut m = dns_metric(1, minute + 1, "A", DnsOutcome::Normal, dur);
            m.domain = "z-fractional-slow.example".to_string();
            window.ingest(&m, NOW_MS);
        }

        // 512 faster domains with higher count: 4 queries totaling 36ms -> 9.000ms (36/4 == 9).
        for i in 0..(2 * RANK_CANDIDATES) {
            let domain = format!("a-faster-{i:04}.example");
            for _ in 0..4 {
                let mut m = dns_metric(1, minute + 2, "A", DnsOutcome::Normal, 9);
                m.domain = domain.clone();
                window.ingest(&m, NOW_MS);
            }
        }

        let live = window.dashboard(NOW_MS, Some(1));
        assert_eq!(live.summary.slowest_domains[0].name, "z-fractional-slow.example");
        assert_eq!(live.summary.slowest_domains[0].count, 3);
        assert!((live.summary.slowest_domains[0].value.unwrap() - 29.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn slowest_compaction_breaks_equal_average_ties_by_higher_count() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        // 2-sample 10ms domain (lexically after "a-*") must outrank 1-sample 10ms domains
        // during per-minute compaction so a 3rd sample in the next minute crosses `count > 2`.
        for _ in 0..2 {
            let mut m = dns_metric(1, minute + 1, "A", DnsOutcome::Normal, 10);
            m.domain = "z-two-sample.example".to_string();
            window.ingest(&m, NOW_MS);
        }
        for i in 0..(2 * RANK_CANDIDATES) {
            let mut m = dns_metric(1, minute + 2, "A", DnsOutcome::Normal, 10);
            m.domain = format!("a-one-sample-{i:04}.example");
            window.ingest(&m, NOW_MS);
        }

        let mut next_min = dns_metric(1, minute + MINUTE_MS + 1, "A", DnsOutcome::Normal, 10);
        next_min.domain = "z-two-sample.example".to_string();
        window.ingest(&next_min, NOW_MS + MINUTE_MS);

        let live = window.dashboard(NOW_MS + MINUTE_MS, Some(1));
        assert_eq!(live.summary.slowest_domains.len(), 1);
        assert_eq!(live.summary.slowest_domains[0].name, "z-two-sample.example");
        assert_eq!(live.summary.slowest_domains[0].count, 3);
        assert_eq!(live.summary.slowest_domains[0].value, Some(10.0));
    }

    #[test]
    fn dashboard_and_lightweight_summary_handle_u64_max_timestamp() {
        let window = DnsRecentWindow::new();
        window.ingest(&dns_metric(1, u64::MAX, "A", DnsOutcome::Normal, 25), u64::MAX);

        let dash = window.dashboard(u64::MAX, None);
        assert_eq!(dash.minutes.len(), 6);
        assert_eq!(dash.minutes.last().unwrap().start_ms, minute_start(u64::MAX));
        assert_eq!(dash.minutes.last().unwrap().queries, 1);
        assert_eq!(dash.summary.total_queries, 1);
        assert_eq!(dash.summary.avg_duration_ms, 25.0);

        let light = window.lightweight_summary(u64::MAX);
        assert_eq!(light.total_queries, 1);
        assert_eq!(light.avg_duration_ms, 25.0);
    }

    #[test]
    fn high_water_interners_and_scratch_reclaim_on_idle_and_active_subsidence() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        // Spread >5,000 unique domains and client IPs across 16 flows so neither per-bucket
        // compaction nor small initial capacities prevent >4,096 high-water growth.
        for i in 0..5_500u32 {
            let flow = i % 16;
            let mut m = dns_metric(flow, minute + 1, "A", DnsOutcome::Normal, 12);
            m.domain = format!("spike-{i:05}.example");
            m.src_ip = IpAddr::V4(Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 1));
            window.ingest(&m, NOW_MS);
        }

        // Trigger a dashboard read so the pooled ReadScratch also expands past 4,096 slots.
        let spike_dash = window.dashboard(NOW_MS, None);
        assert_eq!(spike_dash.summary.total_queries, 5_500);
        assert!(
            read_or_recover(&window.inner).domains.allocated_capacity() > SCRATCH_SHRINK_THRESHOLD
        );
        assert!(
            lock_or_recover(&window.scratch_pool)[0].max_allocated_capacity()
                > SCRATCH_SHRINK_THRESHOLD
        );

        // Case 1: Active low-cardinality traffic continues after the spike minute expires.
        let later = NOW_MS + 7 * MINUTE_MS;
        let mut steady = dns_metric(1, minute_start(later) + 5, "A", DnsOutcome::Normal, 8);
        steady.domain = "steady.example".to_string();
        window.ingest(&steady, later);

        {
            let state = read_or_recover(&window.inner);
            assert_eq!(state.domains.live_count(), 1);
            assert!(
                state.domains.allocated_capacity() <= INTERNER_RECLAIM_CAP,
                "active compaction must shrink domain interner after spike expires"
            );
            assert!(
                state.clients.allocated_capacity() <= INTERNER_RECLAIM_CAP,
                "active compaction must shrink client interner after spike expires"
            );
        }
        assert!(
            lock_or_recover(&window.scratch_pool)[0].max_allocated_capacity()
                <= SCRATCH_SHRINK_THRESHOLD,
            "pooled ReadScratch must shrink once spike interner slots are reclaimed"
        );
        assert_eq!(window.dashboard(later, None).summary.top_domains[0].name, "steady.example");

        // Case 2: Complete idle expiration resets remaining interner tables to empty.
        window.evict_expired(later + 7 * MINUTE_MS);
        assert_eq!(window.bucket_count(), 0);
        let state = read_or_recover(&window.inner);
        assert_eq!(state.domains.live_count(), 0);
        assert_eq!(state.clients.live_count(), 0);
    }

    #[test]
    fn compact_latency_matches_hdrhistogram_across_small_dense_and_large_tiers() {
        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);
        let mut reference = Histogram::<u64>::new(3).unwrap();

        let mut samples = vec![0u32, 1, 10, 11, 50, 51, 100, 101, 128, 500, 501, 1000, 1001, 2047];
        for ms in 129..=300 {
            samples.push(ms);
        }
        for &ms in &samples {
            window.ingest(&dns_metric(1, minute + 1, "A", DnsOutcome::Normal, ms), NOW_MS);
            reference.record(u64::from(ms.max(1))).unwrap();
        }

        let fast_dash = window.dashboard(NOW_MS, Some(1));
        assert_eq!(fast_dash.summary.p50_duration_ms, reference.value_at_quantile(0.50) as f64);
        assert_eq!(fast_dash.summary.p95_duration_ms, reference.value_at_quantile(0.95) as f64);
        assert_eq!(fast_dash.summary.p99_duration_ms, reference.value_at_quantile(0.99) as f64);
        assert_eq!(fast_dash.summary.max_duration_ms, reference.max() as f64);
        assert!((fast_dash.summary.avg_duration_ms - reference.mean()).abs() < 1e-9);

        for ms in [2048u32, 4096, 12_500] {
            window.ingest(&dns_metric(1, minute + 2, "A", DnsOutcome::NxDomain, ms), NOW_MS);
            reference.record(u64::from(ms)).unwrap();
        }

        let large_dash = window.dashboard(NOW_MS, Some(1));
        assert_eq!(large_dash.summary.p50_duration_ms, reference.value_at_quantile(0.50) as f64);
        assert_eq!(large_dash.summary.p95_duration_ms, reference.value_at_quantile(0.95) as f64);
        assert_eq!(large_dash.summary.p99_duration_ms, reference.value_at_quantile(0.99) as f64);
        assert_eq!(large_dash.summary.max_duration_ms, reference.max() as f64);
        assert!((large_dash.summary.avg_duration_ms - reference.mean()).abs() < 1e-9);
    }

    #[test]
    fn high_flow_ids_mapped_ipv6_tiebreak_and_unknown_record_types_match_contracts() {
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::RecordType;

        let window = DnsRecentWindow::new();
        let minute = minute_start(NOW_MS);

        let events = [
            // `10.0.0.2` via IPv4 + IPv4-mapped IPv6 must merge to count 2.
            DnsMetricEvent {
                flow_id: 128, // >= FAST_FLOW_SLOTS (64)
                domain: Arc::from("mapped.example"),
                query_type: RecordType::A,
                response_code: ResponseCode::NoError,
                status: DnsOutcome::Hit,
                report_time: minute + 1,
                duration_ms: 1,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                answers: Vec::new(),
            },
            DnsMetricEvent {
                flow_id: 128,
                domain: Arc::from("mapped.example"),
                query_type: RecordType::AAAA,
                response_code: ResponseCode::NoError,
                status: DnsOutcome::Hit,
                report_time: minute + 2,
                duration_ms: 1,
                src_ip: IpAddr::V6(Ipv4Addr::new(10, 0, 0, 2).to_ipv6_mapped()),
                answers: Vec::new(),
            },
            // `RecordType::Unknown(1)` and `RecordType::Unknown(28)` format to `"Unknown"`,
            // so they must classify as `Other` (matching baseline/SQLite), never `A`/`AAAA`.
            DnsMetricEvent {
                flow_id: 128,
                domain: Arc::from("other.example"),
                query_type: RecordType::Unknown(1),
                response_code: ResponseCode::NoError,
                status: DnsOutcome::Normal,
                report_time: minute + 3,
                duration_ms: 12,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
                answers: Vec::new(),
            },
            DnsMetricEvent {
                flow_id: 128,
                domain: Arc::from("other.example"),
                query_type: RecordType::Unknown(28),
                response_code: ResponseCode::NoError,
                status: DnsOutcome::Hit,
                report_time: minute + 4,
                duration_ms: 1,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
                answers: Vec::new(),
            },
        ];
        window.ingest_events(&events, NOW_MS);

        let dash = window.dashboard(NOW_MS, Some(128));
        assert_eq!(dash.summary.total_queries, 4);
        assert_eq!(dash.summary.total_v4, 1);
        assert_eq!(dash.summary.hit_count_v4, 1);
        assert_eq!(dash.summary.total_v6, 1);
        assert_eq!(dash.summary.hit_count_v6, 1);
        assert_eq!(dash.summary.total_other, 2);
        assert_eq!(dash.summary.hit_count_other, 1);
        assert_eq!(dash.summary.top_clients.len(), 2);
        assert_eq!(dash.summary.top_clients[0].name, "10.0.0.10");
        assert_eq!(dash.summary.top_clients[0].count, 2);
        assert_eq!(dash.summary.top_clients[1].name, "10.0.0.2");
        assert_eq!(dash.summary.top_clients[1].count, 2);

        // Verify fast-slot boundaries (0, 63) and high u32 flow IDs (64, u32::MAX) never alias.
        for (idx, flow_id) in [0u32, 63, 64, u32::MAX].into_iter().enumerate() {
            for _ in 0..=idx {
                window.ingest(&dns_metric(flow_id, minute + 5, "A", DnsOutcome::Hit, 1), NOW_MS);
            }
        }
        for (idx, flow_id) in [0u32, 63, 64, u32::MAX].into_iter().enumerate() {
            assert_eq!(window.dashboard(NOW_MS, Some(flow_id)).summary.total_queries, idx + 1);
        }
    }
}
