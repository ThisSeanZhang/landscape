use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use landscape_common::system::config::ConnectMetricRuntimeConfig;
use landscape_common::system::metric::connect::{
    ConnectKey, ConnectMetric, ConnectMetricPoint, ConnectRealtimeStatus, ConnectStatusType,
    IfaceRealtimeStat, IpRealtimeStat,
};

use super::batch::Batch;
use super::history::History;
use super::realtime::{Contribution, Rates, Realtime};
use crate::runtime::MS_PER_MINUTE;

const STALE_TIMEOUT_MS: u64 = 5 * MS_PER_MINUTE;
const DEFAULT_CONNECT_SAMPLE_INTERVAL_MS: u64 = 5 * 1000;

pub(crate) fn second_window_ms(config: &ConnectMetricRuntimeConfig) -> u64 {
    config.second_window_minutes.max(1).saturating_mul(MS_PER_MINUTE)
}

pub(crate) fn second_ring_capacity(config: &ConnectMetricRuntimeConfig) -> usize {
    let target_points = second_window_ms(config) / DEFAULT_CONNECT_SAMPLE_INTERVAL_MS;
    target_points.saturating_add(8).clamp(32, 4096) as usize
}

struct Flow {
    // The writer needs the original wire fields, including on the next minute crossing.
    // This also holds the newest chart point, so one-shot flows need no ring allocation.
    last: ConnectMetric,
    rates: Rates,
    // Unknown reports inherit the last known display status. The writer and
    // chart still see the status that was actually reported.
    status: ConnectStatusType,
    chart: History,
    open_pos: usize,
}

impl Flow {
    fn new(last: ConnectMetric) -> Self {
        Self {
            rates: Rates::between(None, &last),
            status: last.status_type(),
            chart: History::new(&last),
            last,
            open_pos: 0,
        }
    }

    // FlowTable::open contains this ID exactly when the flow is not finalized.
    // An Unknow report can reopen it while the display status stays Disabled.
    fn finalized(&self) -> bool {
        self.last.status_type() == ConnectStatusType::Disabled
    }

    fn contribution(&self, cutoff: u64) -> Option<Contribution> {
        (self.status != ConnectStatusType::Disabled && self.last.report_time >= cutoff)
            .then(|| Contribution::new(&self.last, self.rates))
    }

    fn finalize(&mut self, history: Option<&mut Batch>) {
        self.last.status = ConnectStatusType::Disabled.into();
        self.status = ConnectStatusType::Disabled;
        if let Some(batch) = history {
            batch.record_final(&self.last);
        }
    }

    fn update(&mut self, metric: ConnectMetric, window: u64, cap: usize) {
        if metric.report_time > self.last.report_time {
            self.rates = Rates::between(Some(&self.last), &metric);
        }

        self.chart.update(&self.last, &metric, window, cap);
        if metric.status_type() != ConnectStatusType::Unknow {
            self.status = metric.status_type();
        }
        self.last = metric;
    }

    fn info(&self) -> ConnectRealtimeStatus {
        let metric = &self.last;
        ConnectRealtimeStatus {
            key: metric.key(),
            src_ip: metric.src_ip(),
            dst_ip: metric.dst_ip(),
            src_port: metric.src_port,
            dst_port: metric.dst_port,
            l4_proto: metric.l4_proto,
            l3_proto: metric.l3_proto,
            flow_id: metric.flow_id,
            trace_id: metric.trace_id,
            gress: metric.gress,
            ifindex: metric.ifindex,
            create_time_ms: metric.create_time_ms(),
            ingress_bps: self.rates.ingress_bps,
            egress_bps: self.rates.egress_bps,
            ingress_pps: self.rates.ingress_pps,
            egress_pps: self.rates.egress_pps,
            last_report_time: metric.report_time,
            status: self.status.clone(),
        }
    }
}

#[derive(Default)]
pub(super) struct FlowTable {
    // Keep the large records dense. A hash table resize moves only keys and indices.
    by_key: HashMap<ConnectKey, usize>,
    flows: Vec<Flow>,
    // Each unfinalized flow appears exactly once. A back-reference allows removal
    // from a timestamp shared by many flows without searching the bucket.
    open: BTreeMap<u64, Vec<usize>>,
    open_count: usize,
    // One wakeup per nonempty chart, keyed by the oldest point at scheduling time.
    // Appends can only advance that point, so an early wakeup is safe.
    charts: BTreeMap<u64, Vec<ConnectKey>>,
    points: usize,
    realtime: Realtime,
    realtime_cutoff: u64,
}

impl FlowTable {
    fn attach(&mut self, id: usize) {
        let flow = &mut self.flows[id];
        let bucket = self.open.entry(flow.last.report_time).or_default();
        flow.open_pos = bucket.len();
        bucket.push(id);
        self.open_count += 1;
    }

    fn detach(&mut self, id: usize) {
        let flow = &self.flows[id];
        let time = flow.last.report_time;
        let pos = flow.open_pos;
        let bucket = self.open.get_mut(&time).unwrap();
        bucket.swap_remove(pos);
        if let Some(&moved) = bucket.get(pos) {
            self.flows[moved].open_pos = pos;
        }
        if bucket.is_empty() {
            self.open.remove(&time);
        } else if bucket.capacity() > 64 && bucket.len() <= bucket.capacity() / 4 {
            bucket.shrink_to_fit();
        }
        self.open_count -= 1;
    }

    fn evict(&mut self, key: &ConnectKey) {
        let id = self.by_key.remove(key).unwrap();
        self.flows.swap_remove(id);
        if let Some(moved) = self.flows.get(id) {
            *self.by_key.get_mut(&moved.last.key()).unwrap() = id;
            if !moved.finalized() {
                self.open.get_mut(&moved.last.report_time).unwrap()[moved.open_pos] = id;
            }
        }
    }

    pub fn process(
        &mut self,
        metric: ConnectMetric,
        window: u64,
        cap: usize,
        mut history: Option<&mut Batch>,
    ) {
        let key = metric.key();
        let time = metric.report_time;
        let closing = metric.status_type() == ConnectStatusType::Disabled;
        let (id, old, already_attached) = match self.by_key.entry(key.clone()) {
            Entry::Occupied(entry) => {
                let id = *entry.get();
                let flow = &self.flows[id];
                if time < flow.last.report_time {
                    return;
                }
                if let Some(batch) = history.as_deref_mut() {
                    batch.record_progress(&flow.last, &metric);
                }
                let old = flow.contribution(self.realtime_cutoff);
                let already_attached =
                    !flow.finalized() && !closing && flow.last.report_time == time;
                if !flow.finalized() && !already_attached {
                    self.detach(id);
                }
                let flow = &mut self.flows[id];
                if flow.chart.is_empty() {
                    self.charts.entry(time).or_default().push(key);
                }
                self.points -= flow.chart.len();
                flow.update(metric, window, cap);
                (id, old, already_attached)
            }
            Entry::Vacant(entry) => {
                let id = self.flows.len();
                entry.insert(id);
                self.flows.push(Flow::new(metric));
                self.charts.entry(time).or_default().push(key);
                (id, None, false)
            }
        };
        let flow = &self.flows[id];
        self.points += flow.chart.len();
        self.realtime.update(old, flow.contribution(self.realtime_cutoff));
        if closing {
            if let Some(batch) = history {
                batch.record_final(&flow.last);
            }
        } else if !already_attached {
            self.attach(id);
        }
    }

    // Advance only the views, never the writer's state machine. A system clock
    // correction can also move the query window backwards before cleanup.
    fn set_realtime_cutoff(&mut self, cutoff: u64) {
        let old = self.realtime_cutoff;
        for (_, ids) in self.open.range(old.min(cutoff)..old.max(cutoff)) {
            for &id in ids {
                let flow = &self.flows[id];
                if let Some(member) = flow.contribution(cutoff) {
                    self.realtime.add(member);
                } else if let Some(member) = flow.contribution(old) {
                    self.realtime.remove(member);
                }
            }
        }
        self.realtime_cutoff = cutoff;
    }

    pub fn cleanup(
        &mut self,
        now_ms: u64,
        window: u64,
        mut history: Option<&mut Batch>,
    ) -> FlowCacheStats {
        let stale_cutoff = now_ms.saturating_sub(STALE_TIMEOUT_MS);
        let window_cutoff = now_ms.saturating_sub(window);
        let retained = self.flows.len();
        let open = self.open_count;
        self.set_realtime_cutoff(stale_cutoff);

        while let Some(mut entry) = self.open.first_entry()
            && *entry.key() < stale_cutoff
        {
            // Pop in place. Evicting a flow without a chart can move another
            // member of this bucket, whose back-reference must remain valid.
            let id = entry.get_mut().pop().unwrap();
            if entry.get().is_empty() {
                entry.remove();
            }
            self.open_count -= 1;
            let flow = &mut self.flows[id];
            flow.finalize(history.as_deref_mut());
            if flow.chart.is_empty() {
                // A shorter chart window already retired the last sample.
                let key = flow.last.key();
                self.evict(&key);
            }
        }

        while let Some(entry) = self.charts.first_entry()
            && *entry.key() < window_cutoff
        {
            for key in entry.remove() {
                let flow = &mut self.flows[self.by_key[&key]];
                self.points -= flow.chart.len();
                flow.chart.trim(&flow.last, window_cutoff);
                self.points += flow.chart.len();
                if let Some(first) = flow.chart.first_time(&flow.last) {
                    self.charts.entry(first).or_default().push(key);
                } else if flow.finalized() {
                    self.evict(&key);
                }
            }
        }

        if self.flows.capacity() > 64 && self.flows.len() <= self.flows.capacity() / 4 {
            self.flows.shrink_to_fit();
            self.by_key.shrink_to_fit();
        }
        self.realtime.shrink();
        // As before, finalized_flows includes rows evicted during this sweep.
        FlowCacheStats {
            active_flows: self.realtime.count,
            finalized_flows: retained - self.open_count,
            finalized_in_run: open - self.open_count,
            second_ring_points: self.points,
        }
    }

    pub fn finalize_all(&mut self) -> Batch {
        let mut batch = Batch::default();
        let mut empty_charts = Vec::new();
        for ids in self.open.values() {
            for &id in ids {
                let flow = &mut self.flows[id];
                flow.finalize(Some(&mut batch));
                if flow.chart.is_empty() {
                    empty_charts.push(flow.last.key());
                }
            }
        }
        self.open.clear();
        self.open_count = 0;
        // Empty charts have no scheduled cleanup. Evict by key after traversal
        // because swap_remove can move another flow to a different ID.
        for key in empty_charts {
            self.evict(&key);
        }
        self.realtime = Realtime::default();
        batch
    }
}

pub(super) struct FlowCacheStats {
    pub active_flows: usize,
    pub finalized_flows: usize,
    pub finalized_in_run: usize,
    pub second_ring_points: usize,
}

// One lock publishes chart, connection list and all group changes together.
// Writers never hold it across an await.
#[derive(Default)]
pub(super) struct FlowCache(RwLock<FlowTable>);

impl FlowCache {
    fn read(&self) -> RwLockReadGuard<'_, FlowTable> {
        self.0.read().unwrap_or_else(|poisoned| {
            tracing::error!("metric flow cache lock poisoned; recovering the inner state");
            poisoned.into_inner()
        })
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, FlowTable> {
        self.0.write().unwrap_or_else(|poisoned| {
            tracing::error!("metric flow cache lock poisoned; recovering the inner state");
            poisoned.into_inner()
        })
    }

    // The common read path only needs a shared lock. Recheck under the write
    // lock when the time boundary crosses a report between scheduled sweeps.
    fn realtime(&self, now_ms: u64) -> RwLockReadGuard<'_, FlowTable> {
        let cutoff = now_ms.saturating_sub(STALE_TIMEOUT_MS);
        let table = self.read();
        let old = table.realtime_cutoff;
        if table.open.range(old.min(cutoff)..old.max(cutoff)).next().is_none() {
            return table;
        }
        drop(table);
        let mut table = self.write();
        table.set_realtime_cutoff(cutoff);
        RwLockWriteGuard::downgrade(table)
    }

    pub fn connect_infos(&self, now_ms: u64) -> Vec<ConnectRealtimeStatus> {
        let cutoff = now_ms.saturating_sub(STALE_TIMEOUT_MS);
        let table = self.read();
        let buckets = table.open.range(cutoff..);
        let mut infos = Vec::with_capacity(buckets.clone().map(|(_, ids)| ids.len()).sum());
        for (_, ids) in buckets.rev() {
            for &id in ids {
                let flow = &table.flows[id];
                if flow.status != ConnectStatusType::Disabled {
                    infos.push(flow.info());
                }
            }
        }
        infos
    }

    pub fn ip_stats(&self, now_ms: u64, is_src: bool) -> Vec<IpRealtimeStat> {
        self.realtime(now_ms).realtime.ip_stats(is_src)
    }

    pub fn iface_stats(&self, now_ms: u64) -> Vec<IfaceRealtimeStat> {
        let mut stats = self.realtime(now_ms).realtime.iface_stats();
        stats.sort_unstable_by_key(|s| std::cmp::Reverse(s.stats.ingress_bps));
        stats
    }

    pub fn second_points_by_key(&self, key: &ConnectKey, cutoff: u64) -> Vec<ConnectMetricPoint> {
        let table = self.read();
        let Some(&id) = table.by_key.get(key) else { return Vec::new() };
        let flow = &table.flows[id];
        flow.chart.since(&flow.last, cutoff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::batch::BucketKind;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_metric(
        create_time: u64,
        cpu_id: u32,
        report_time: u64,
        ingress_bytes: u64,
        egress_bytes: u64,
    ) -> ConnectMetric {
        ConnectMetric::from_domain(
            create_time,
            cpu_id,
            report_time,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
            10_000 + cpu_id as u16,
            20_000 + cpu_id as u16,
            cpu_id as u8,
            cpu_id as u8,
            cpu_id + 10,
            ingress_bytes,
            ingress_bytes / 10,
            egress_bytes,
            egress_bytes / 10,
            ConnectStatusType::Active,
        )
    }

    const WINDOW_MS: u64 = 5 * 60 * 1000;
    const RING_CAP: usize = 64;

    #[test]
    fn process_connect_metric_creates_active_flow_without_batch() {
        let flow = FlowCache::default();
        let mut batch = Batch::default();
        flow.write().process(
            test_metric(1_000, 0, 60_000, 100, 200),
            WINDOW_MS,
            RING_CAP,
            Some(&mut batch),
        );
        assert!(batch.is_empty());

        let infos = flow.connect_infos(70_000);
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].key.cpu_id, 0);
        assert!(infos[0].ingress_bps > 0);
        assert!(infos[0].egress_bps > 0);
    }

    #[test]
    fn process_connect_metric_disabled_flow_emits_buckets_and_summary() {
        let flow = FlowCache::default();
        let mut metric = test_metric(1_000, 0, 60_000, 100, 200);
        metric.status = ConnectStatusType::Disabled.into();
        let mut batch = Batch::default();
        flow.write().process(metric, WINDOW_MS, RING_CAP, Some(&mut batch));

        assert_eq!(batch.summary_metrics.len(), 1);
        assert_eq!(batch.bucket_writes.len(), 3);
        let kinds: Vec<_> = batch.bucket_writes.iter().map(|w| w.kind).collect();
        assert!(kinds.contains(&BucketKind::Minute));
        assert!(kinds.contains(&BucketKind::Hour));
        assert!(kinds.contains(&BucketKind::Day));
        assert_eq!(batch.bucket_writes[0].bucket_report_time, 60_000);

        assert!(flow.connect_infos(70_000).is_empty());
    }

    #[test]
    fn minute_slot_transition_emits_minute_bucket_and_summary() {
        let flow = FlowCache::default();
        let mut first = Batch::default();
        flow.write().process(
            test_metric(1_000, 0, 60_000, 100, 200),
            WINDOW_MS,
            RING_CAP,
            Some(&mut first),
        );
        assert!(first.is_empty());

        let mut second = Batch::default();
        flow.write().process(
            test_metric(1_000, 0, 120_000, 300, 600),
            WINDOW_MS,
            RING_CAP,
            Some(&mut second),
        );
        assert_eq!(second.summary_metrics.len(), 1);
        assert_eq!(second.bucket_writes.len(), 1);
        assert_eq!(second.bucket_writes[0].kind, BucketKind::Minute);
        assert_eq!(second.bucket_writes[0].bucket_report_time, 60_000);
        assert_eq!(second.summary_metrics[0].ingress_bytes, 300);
    }

    #[test]
    fn late_report_cannot_rewind_live_state_or_emit_an_extra_history_bucket() {
        let flow = FlowCache::default();
        let mut batch = Batch::default();
        for time in [59_000, 60_000, 59_500, 61_000] {
            flow.write().process(
                test_metric(1_000, 0, time, 100, 200),
                WINDOW_MS,
                RING_CAP,
                Some(&mut batch),
            );
        }
        let key = test_metric(1_000, 0, 60_000, 100, 200).key();
        let reports: Vec<_> =
            flow.second_points_by_key(&key, 0).iter().map(|p| p.report_time).collect();
        assert_eq!(reports, [59_000, 60_000, 61_000]);
        assert_eq!(batch.bucket_writes.len(), 1);
        assert_eq!(batch.summary_metrics.len(), 1);
        assert_eq!(batch.summary_metrics[0].report_time, 60_000);
    }

    #[test]
    fn stale_flow_is_finalized_and_removed_by_cleanup() {
        let flow = FlowCache::default();
        flow.write().process(test_metric(1_000, 0, 60_000, 100, 200), WINDOW_MS, RING_CAP, None);

        let now_ms = 60_000 + STALE_TIMEOUT_MS + 40_000;
        let mut batch = Batch::default();
        let stats = flow.write().cleanup(now_ms, WINDOW_MS, Some(&mut batch));
        assert_eq!(stats.finalized_in_run, 1);
        assert_eq!(stats.finalized_flows, 1);
        assert_eq!(batch.bucket_writes.len(), 3);
        assert!(flow.connect_infos(now_ms).is_empty());
    }

    #[test]
    fn active_flow_survives_cleanup_within_window() {
        let flow = FlowCache::default();
        flow.write().process(test_metric(1_000, 0, 60_000, 100, 200), WINDOW_MS, RING_CAP, None);

        let now_ms = 60_000 + 60_000;
        let mut batch = Batch::default();
        let stats = flow.write().cleanup(now_ms, WINDOW_MS, Some(&mut batch));
        assert_eq!(stats.finalized_in_run, 0);
        assert_eq!(stats.active_flows, 1);
        assert!(batch.is_empty());
        assert_eq!(flow.connect_infos(now_ms).len(), 1);
    }

    #[test]
    fn second_ring_points_respect_window_cutoff() {
        let flow = FlowCache::default();
        let key = ConnectKey { create_time: 1_000 * 1_000_000, cpu_id: 0 };
        for t in [60_000u64, 61_000, 62_000, 63_000] {
            flow.write().process(test_metric(1_000, 0, t, 100, 200), WINDOW_MS, RING_CAP, None);
        }

        let points = flow.second_points_by_key(&key, 62_000);
        let times: Vec<_> = points.iter().map(|p| p.report_time).collect();
        assert_eq!(times, vec![62_000, 63_000]);
    }

    #[test]
    fn realtime_ip_stats_aggregate_by_source_ip() {
        let flow = FlowCache::default();
        flow.write().process(test_metric(1_000, 0, 60_000, 100, 200), WINDOW_MS, RING_CAP, None);
        flow.write().process(test_metric(2_000, 1, 61_000, 300, 400), WINDOW_MS, RING_CAP, None);

        let stats = flow.ip_stats(70_000, true);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].stats.active_conns, 2);
        assert!(stats[0].stats.ingress_bps > 0);
    }

    #[test]
    fn iface_realtime_stats_read_incremental_cache() {
        let flow = FlowCache::default();
        flow.write().process(test_metric(1_000, 0, 60_000, 100, 200), WINDOW_MS, RING_CAP, None);
        flow.write().process(test_metric(2_000, 1, 61_000, 300, 400), WINDOW_MS, RING_CAP, None);

        let stats = flow.iface_stats(70_000);
        assert_eq!(stats.len(), 2);
        assert!(stats.iter().all(|s| s.stats.active_conns == 1));
        let total_conns: u32 = stats.iter().map(|s| s.stats.active_conns).sum();
        assert_eq!(total_conns, 2);
    }

    #[test]
    fn finalized_flows_leave_iface_realtime_cache() {
        let flow = FlowCache::default();
        flow.write().process(test_metric(1_000, 0, 60_000, 100, 200), WINDOW_MS, RING_CAP, None);
        assert_eq!(flow.iface_stats(70_000).len(), 1);

        let mut closed = test_metric(1_000, 0, 61_000, 200, 400);
        closed.status = ConnectStatusType::Disabled.into();
        flow.write().process(closed, WINDOW_MS, RING_CAP, None);

        assert!(flow.iface_stats(70_000).is_empty());
    }

    #[test]
    fn group_visibility_tracks_each_member_at_the_inclusive_stale_boundary() {
        let cache = FlowCache::default();
        let mut fresh = test_metric(1_000, 1, 3_000, 200, 400);
        fresh.ifindex = 10;
        cache.write().process(test_metric(1_000, 0, 2_000, 100, 200), WINDOW_MS, RING_CAP, None);
        cache.write().process(fresh, WINDOW_MS, RING_CAP, None);

        let boundary = 2_000 + STALE_TIMEOUT_MS;
        assert_eq!(cache.iface_stats(boundary)[0].stats.active_conns, 2);
        assert_eq!(cache.connect_infos(boundary + 1).len(), 1);
        let stats = cache.iface_stats(boundary + 1);
        assert_eq!(stats[0].stats.active_conns, 1);
        assert_eq!(stats[0].stats.ingress_bps, 800);
        for src in [true, false] {
            assert_eq!(cache.ip_stats(boundary + 1, src)[0].stats.active_conns, 1);
        }

        // A read is reversible on clock rollback. Only cleanup emits a final row.
        assert_eq!(cache.ip_stats(boundary, false)[0].stats.active_conns, 2);
        let mut batch = Batch::default();
        let stats = cache.write().cleanup(boundary + 1, WINDOW_MS, Some(&mut batch));
        assert_eq!((stats.active_flows, stats.finalized_in_run), (1, 1));
        assert_eq!(batch.summary_metrics.len(), 1);
        assert_eq!(batch.summary_metrics[0].cpu_id, 0);
        assert_eq!(cache.iface_stats(boundary)[0].stats.active_conns, 1);
    }

    #[test]
    fn newest_member_leaving_restores_interface_time_and_rekeys_ip_totals() {
        let cache = FlowCache::default();
        let mut moving = test_metric(1_000, 1, 3_000, 100, 200);
        moving.ifindex = 10;
        cache.write().process(test_metric(1_000, 0, 2_000, 100, 200), WINDOW_MS, RING_CAP, None);
        cache.write().process(moving.clone(), WINDOW_MS, RING_CAP, None);
        assert_eq!(cache.iface_stats(3_000)[0].last_report_time, 3_000);

        moving.ifindex = 20;
        moving.l3_proto = landscape_common::system::metric::connect::LANDSCAPE_IPV6_TYPE;
        moving.src_addr = [1; 16];
        moving.dst_addr = [2; 16];
        cache.write().process(moving.clone(), WINDOW_MS, RING_CAP, None);
        let groups = cache.iface_stats(3_000);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].ifindex, 10);
        assert_eq!(groups[0].last_report_time, 2_000);
        assert_eq!(groups[1].stats.ingress_bps, 400, "equal timestamps keep the rate");
        for (src, ip) in [(true, moving.src_ip()), (false, moving.dst_ip())] {
            let groups = cache.ip_stats(3_000, src);
            assert_eq!(groups.len(), 2);
            assert!(groups.iter().any(|g| g.ip == ip && g.stats.ingress_bps == 400));
        }
    }

    #[test]
    fn same_interface_updates_preserve_shared_report_times() {
        let cache = FlowCache::default();
        let mut other = test_metric(1_000, 1, 2_000, 200, 400);
        other.ifindex = 10;
        let first = test_metric(1_000, 0, 2_000, 100, 200);
        for metric in [other, first.clone(), first] {
            cache.write().process(metric, WINDOW_MS, RING_CAP, None);
        }
        let check = |time, count, bps| {
            let groups = cache.iface_stats(3_000);
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].last_report_time, time);
            assert_eq!(groups[0].stats.active_conns, count);
            assert_eq!(groups[0].stats.ingress_bps, bps);
        };
        check(2_000, 2, 2_400);
        let mut updated = test_metric(1_000, 0, 3_000, 400, 800);
        cache.write().process(updated.clone(), WINDOW_MS, RING_CAP, None);
        check(3_000, 2, 4_000);
        updated.status = ConnectStatusType::Disabled.into();
        cache.write().process(updated, WINDOW_MS, RING_CAP, None);
        check(2_000, 1, 1_600);
    }

    #[test]
    fn overflowing_groups_recover_the_exact_remainder_after_close() {
        let cache = FlowCache::default();
        let mut large = test_metric(1_000, 0, 1_001, u64::MAX, u64::MAX);
        let mut small = test_metric(1_000, 1, 2_000, 100, 200);
        small.ifindex = large.ifindex;
        cache.write().process(large.clone(), WINDOW_MS, RING_CAP, None);
        cache.write().process(small, WINDOW_MS, RING_CAP, None);

        let check = |expected| {
            for src in [true, false] {
                assert_eq!(cache.ip_stats(2_000, src)[0].stats.ingress_bps, expected);
            }
            assert_eq!(cache.iface_stats(2_000)[0].stats.ingress_bps, expected);
        };
        check(u64::MAX);
        large.status = ConnectStatusType::Disabled.into();
        cache.write().process(large, WINDOW_MS, RING_CAP, None);
        check(800);
    }

    #[test]
    fn capped_chart_reschedules_only_its_oldest_surviving_sample() {
        let mut table = FlowTable::default();
        let cap = 68;
        for n in 0..200 {
            table.process(test_metric(1_000, 0, 2_000 + n, n, n), WINDOW_MS, cap, None);
        }
        let flow = &table.flows[0];
        assert_eq!(flow.chart.len(), cap);
        assert_eq!(flow.chart.first_time(&flow.last), Some(2_132));
        assert_eq!(flow.chart.since(&flow.last, 2_198).len(), 2);
        assert_eq!(table.charts.values().map(Vec::len).sum::<usize>(), 1);

        let stats = table.cleanup(WINDOW_MS + 2_198, WINDOW_MS, None);
        assert_eq!(stats.second_ring_points, 2);
        assert_eq!(table.charts.first_key_value().unwrap().0, &2_198);
        assert_eq!(table.cleanup(WINDOW_MS + 2_200, WINDOW_MS, None).second_ring_points, 0);
        assert!(table.flows.is_empty() && table.open.is_empty() && table.charts.is_empty());
    }

    #[test]
    fn shrinking_chart_capacity_keeps_only_the_newest_samples() {
        for bytes in [100, u64::MAX] {
            let mut table = FlowTable::default();
            for time in 2_000..2_005 {
                table.process(test_metric(1_000, 0, time, bytes, 100), WINDOW_MS, 5, None);
            }
            for (time, cap, expected) in [
                (2_005, 3, &[2_003, 2_004, 2_005][..]),
                (2_006, 1, &[2_006]),
                (2_007, 2, &[2_006, 2_007]),
                (2_008, 0, &[2_008]),
            ] {
                table.process(test_metric(1_000, 0, time, bytes, 100), WINDOW_MS, cap, None);
                let flow = &table.flows[0];
                let chart = flow.chart.since(&flow.last, 0);
                assert_eq!(chart.iter().map(|p| p.report_time).collect::<Vec<_>>(), expected);
                assert_eq!(table.points, expected.len());
            }
        }
    }

    #[test]
    fn wrapped_chart_preserves_full_width_counters_and_time_during_promotion() {
        let cache = FlowCache::default();
        let mut metric = test_metric(1_000, 0, 2_000, 100, 200);
        let key = metric.key();
        let mut expected = Vec::new();
        for i in 0..10 {
            metric.report_time += 1;
            metric.ingress_bytes = if i == 7 { u64::MAX } else { i };
            metric.egress_packets = if i == 8 { u64::MAX } else { i * 2 };
            metric.status = (i % 3) as u8;
            expected.push(ConnectMetricPoint {
                report_time: metric.report_time,
                ingress_bytes: metric.ingress_bytes,
                ingress_packets: metric.ingress_packets,
                egress_bytes: metric.egress_bytes,
                egress_packets: metric.egress_packets,
                status: metric.status_type(),
            });
            cache.write().process(metric.clone(), WINDOW_MS, 5, None);
            let start = expected.len().saturating_sub(5);
            assert_eq!(cache.second_points_by_key(&key, 0), expected[start..]);
        }
        cache.write().cleanup(WINDOW_MS + 2_009, WINDOW_MS, None);
        assert_eq!(cache.second_points_by_key(&key, 0), expected[8..]);

        // A report can precede its creation timestamp, or arrive more than
        // u32::MAX milliseconds later. Both must round-trip unchanged.
        for time in [999, 1_001 + u64::from(u32::MAX), u64::MAX - 1] {
            let mut flow = Flow::new(test_metric(1_000, 0, time, 100, 200));
            flow.update(test_metric(1_000, 0, time + 1, 100, 200), WINDOW_MS, 5);
            let chart = flow.chart.since(&flow.last, 0);
            assert_eq!((chart[0].report_time, chart[1].report_time), (time, time + 1));
        }
    }

    #[test]
    fn empty_chart_preserves_the_rate_baseline_and_expires_with_the_flow() {
        let cache = FlowCache::default();
        let first = test_metric(1_000, 0, 2_000, 100, 200);
        let key = first.key();
        cache.write().process(first, MS_PER_MINUTE, RING_CAP, None);
        let stats = cache.write().cleanup(62_001, MS_PER_MINUTE, None);
        assert_eq!((stats.active_flows, stats.second_ring_points), (1, 0));
        assert!(cache.second_points_by_key(&key, 0).is_empty());

        cache.write().process(
            test_metric(1_000, 0, 82_000, 300, 600),
            MS_PER_MINUTE,
            RING_CAP,
            None,
        );
        assert_eq!(cache.connect_infos(82_000)[0].ingress_bps, 20);
        assert_eq!(cache.second_points_by_key(&key, 0).len(), 1);
        let mut table = cache.write();
        table.cleanup(142_001, MS_PER_MINUTE, None);
        assert!(table.charts.is_empty());
        let stats = table.cleanup(82_001 + STALE_TIMEOUT_MS, MS_PER_MINUTE, None);
        assert_eq!(stats.finalized_in_run, 1);
        assert!(table.by_key.is_empty() && table.flows.is_empty());
    }

    #[test]
    fn synthetic_close_preserves_the_chart_and_seals_the_disabled_writer_row() {
        let cache = FlowCache::default();
        let window = 2 * STALE_TIMEOUT_MS;
        let first = test_metric(1_000, 0, 2_000, 100, 200);
        let key = first.key();
        cache.write().process(first, window, RING_CAP, None);
        let mut batch = Batch::default();
        let now = 2_001 + STALE_TIMEOUT_MS;
        cache.write().cleanup(now, window, Some(&mut batch));
        cache.write().cleanup(now, window, Some(&mut batch));
        assert_eq!(batch.summary_metrics.len(), 1);
        assert_eq!(batch.bucket_writes.len(), 3);
        assert_eq!(batch.summary_metrics[0].status_type(), ConnectStatusType::Disabled);
        assert_eq!(cache.second_points_by_key(&key, 0)[0].status, ConnectStatusType::Active);

        let mut next = test_metric(1_000, 0, now, 200, 300);
        next.status = 99;
        cache.write().process(next.clone(), window, RING_CAP, Some(&mut batch));
        assert_eq!(batch.bucket_writes[3].metric.status_type(), ConnectStatusType::Disabled);
        assert_eq!(batch.summary_metrics[1].status, 99);
        assert!(cache.connect_infos(now).is_empty());
        next.status = ConnectStatusType::Active.into();
        cache.write().process(next, window, RING_CAP, Some(&mut batch));
        assert_eq!(cache.connect_infos(now).len(), 1);
        let points = cache.second_points_by_key(&key, 0);
        assert_eq!(points[0].status, ConnectStatusType::Active);
        assert_eq!(points[1].status, ConnectStatusType::Unknow);
        assert_eq!(points[2].status, ConnectStatusType::Active);
        assert_eq!(points[1].report_time, points[2].report_time);
    }

    #[test]
    fn bulk_expiry_repairs_moved_indices_and_releases_peak_storage() {
        let mut table = FlowTable::default();
        for id in 0..512 {
            let time = if id % 16 == 1 { 3_000 } else { 2_000 };
            table.process(test_metric(1_000, id, time, 100, 100), WINDOW_MS, RING_CAP, None);
        }
        let peak = (table.flows.capacity(), table.by_key.capacity());
        let stats = table.cleanup(2_001 + STALE_TIMEOUT_MS, WINDOW_MS, None);
        assert_eq!(stats.active_flows, 32);
        assert!(table.flows.capacity() < peak.0 && table.by_key.capacity() < peak.1);
        for id in (1..512).step_by(16) {
            table.process(test_metric(1_000, id, 4_000, 200, 300), WINDOW_MS, RING_CAP, None);
        }
        assert_eq!(table.open.len(), 1);
        for (pos, &id) in table.open[&4_000].iter().enumerate() {
            assert_eq!(table.flows[id].open_pos, pos);
            assert_eq!(table.by_key[&table.flows[id].last.key()], id);
        }
        let stats = table.cleanup(4_001 + STALE_TIMEOUT_MS, WINDOW_MS, None);
        assert_eq!((stats.finalized_in_run, stats.second_ring_points), (32, 0));
        assert!(table.by_key.is_empty() && table.open.is_empty() && table.charts.is_empty());
    }

    fn test_config(window_minutes: u64) -> ConnectMetricRuntimeConfig {
        use landscape_common::system::config::{ConnectMetricConfig, RuntimeConfigSource};
        let mut config = ConnectMetricConfig::default().build_runtime();
        config.second_window_minutes = window_minutes;
        config.write_batch_size = 2;
        config.store.cleanup_interval_secs = 3600;
        config.store.write_flush_interval_secs = 3600;
        config
    }

    #[test]
    fn second_window_ms_clamps_to_one_minute() {
        assert_eq!(second_window_ms(&test_config(0)), 60_000);
        assert_eq!(second_window_ms(&test_config(5)), 5 * 60 * 1000);
    }

    #[test]
    fn second_ring_capacity_respects_clamp_bounds() {
        assert_eq!(second_ring_capacity(&test_config(1)), 32);
        assert_eq!(second_ring_capacity(&test_config(5)), 68);
        assert_eq!(second_ring_capacity(&test_config(340)), 4088);
        assert_eq!(second_ring_capacity(&test_config(100_000)), 4096);
    }

    #[test]
    fn finalize_all_evicts_empty_charts_but_keeps_unexpired_samples() {
        let mut table = FlowTable::default();
        let old = test_metric(1_000, 0, 2_000, 100, 200);
        let fresh = test_metric(1_000, 1, 62_000, 300, 400);
        let old_key = old.key();
        let fresh_key = fresh.key();
        table.process(old, MS_PER_MINUTE, RING_CAP, None);
        table.process(fresh, MS_PER_MINUTE, RING_CAP, None);
        let stats = table.cleanup(62_001, MS_PER_MINUTE, None);
        assert_eq!((stats.active_flows, stats.second_ring_points), (2, 1));

        let batch = table.finalize_all();
        assert_eq!(batch.summary_metrics.len(), 2);
        assert_eq!(batch.bucket_writes.len(), 6);
        assert!(batch.summary_metrics.iter().any(|m| m.key() == old_key));
        assert!(!table.by_key.contains_key(&old_key));
        assert_eq!(table.flows.len(), 1);
        let retained = &table.flows[table.by_key[&fresh_key]];
        assert_eq!(retained.chart.since(&retained.last, 0)[0].status, ConnectStatusType::Active);
        assert!(table.finalize_all().is_empty());
        table.cleanup(122_001, MS_PER_MINUTE, None);
        assert!(table.flows.is_empty() && table.by_key.is_empty() && table.charts.is_empty());
    }

    #[test]
    fn finalize_all_flows_emits_disabled_batches_and_clears_realtime() {
        let flow = FlowCache::default();
        flow.write().process(test_metric(1_000, 0, 60_000, 100, 200), WINDOW_MS, RING_CAP, None);
        flow.write().process(test_metric(2_000, 1, 61_000, 300, 400), WINDOW_MS, RING_CAP, None);
        assert_eq!(flow.iface_stats(70_000).len(), 2);

        let batch = flow.write().finalize_all();
        assert_eq!(batch.summary_metrics.len(), 2);
        assert_eq!(batch.bucket_writes.len(), 6);
        assert!(
            batch.summary_metrics.iter().all(|m| m.status_type() == ConnectStatusType::Disabled)
        );
        assert!(flow.connect_infos(70_000).is_empty());
        assert!(flow.iface_stats(70_000).is_empty());

        let second = flow.write().finalize_all();
        assert!(second.is_empty());
    }
}
