use std::collections::HashMap;

use hdrhistogram::Histogram;
use landscape_common::system::metric::dns::{
    DnsLightweightSummaryResponse, DnsMetric, DnsOutcome, DnsStatEntry, DnsSummaryResponse,
};

use crate::runtime::{MS_PER_MINUTE, clean_ip_string};

pub(crate) const MINUTE_MS: u64 = MS_PER_MINUTE;

#[inline]
pub(crate) fn minute_start(report_time: u64) -> u64 {
    report_time / MINUTE_MS * MINUTE_MS
}

#[inline]
pub(crate) fn minute_end(report_time: u64) -> u64 {
    report_time.div_ceil(MINUTE_MS).saturating_mul(MINUTE_MS)
}

#[inline]
pub(crate) fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsQueryKind {
    A,
    Aaaa,
    Other,
}

impl DnsQueryKind {
    #[inline]
    pub(crate) fn from_str(query_type: &str) -> Self {
        match query_type {
            "A" => Self::A,
            "AAAA" => Self::Aaaa,
            _ => Self::Other,
        }
    }
}

/// 单分钟桶的计数聚合,与 sqlite `query_dns_lightweight_summary` 的 COUNT 语义一致。
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DnsCounters {
    pub total_queries: u64,
    pub total_effective_queries: u64,
    pub cache_hit_count: u64,
    pub total_v4: u64,
    pub hit_count_v4: u64,
    pub total_v6: u64,
    pub hit_count_v6: u64,
    pub total_other: u64,
    pub hit_count_other: u64,
    pub block_count: u64,
    pub filter_count: u64,
    pub nxdomain_count: u64,
    pub error_count: u64,
}

impl DnsCounters {
    #[inline]
    pub(crate) fn record(&mut self, metric: &DnsMetric) {
        self.record_raw(metric.status, DnsQueryKind::from_str(metric.query_type.as_str()));
    }

    #[inline]
    pub(crate) fn record_raw(&mut self, status: DnsOutcome, query_kind: DnsQueryKind) {
        self.total_queries += 1;
        match status {
            DnsOutcome::Hit | DnsOutcome::Stale => self.cache_hit_count += 1,
            DnsOutcome::Block => self.block_count += 1,
            DnsOutcome::Filter => self.filter_count += 1,
            DnsOutcome::NxDomain => self.nxdomain_count += 1,
            DnsOutcome::Error => self.error_count += 1,
            DnsOutcome::Local | DnsOutcome::Normal => {}
        }

        let effective =
            !matches!(status, DnsOutcome::Block | DnsOutcome::Filter | DnsOutcome::Error);
        if effective {
            self.total_effective_queries += 1;
            let is_hit = status.is_cache_hit();
            match query_kind {
                DnsQueryKind::A => {
                    self.total_v4 += 1;
                    self.hit_count_v4 += u64::from(is_hit);
                }
                DnsQueryKind::Aaaa => {
                    self.total_v6 += 1;
                    self.hit_count_v6 += u64::from(is_hit);
                }
                DnsQueryKind::Other => {
                    self.total_other += 1;
                    self.hit_count_other += u64::from(is_hit);
                }
            }
        }
    }

    #[inline]
    pub(crate) fn merge(&mut self, other: &DnsCounters) {
        self.total_queries += other.total_queries;
        self.total_effective_queries += other.total_effective_queries;
        self.cache_hit_count += other.cache_hit_count;
        self.total_v4 += other.total_v4;
        self.hit_count_v4 += other.hit_count_v4;
        self.total_v6 += other.total_v6;
        self.hit_count_v6 += other.hit_count_v6;
        self.total_other += other.total_other;
        self.hit_count_other += other.hit_count_other;
        self.block_count += other.block_count;
        self.filter_count += other.filter_count;
        self.nxdomain_count += other.nxdomain_count;
        self.error_count += other.error_count;
    }
}

/// top-k 计数累加器:记录阶段全量计数、不淘汰,读取(`top`)时按计数降序截断为 k。
/// 不做逐条淘汰——逐条增量到达的热点键若在满桶时被淘汰将永远无法累积
/// (count=1 的新键恒为最小值)。键数上界由单批/单分钟去重键数天然限制,
/// 截断只发生在输出时,内存峰值受限于批/分钟内的去重键数。
#[derive(Debug, Clone)]
pub(crate) struct CountTopK<V> {
    cap: usize,
    entries: HashMap<V, u64>,
}

impl<V> CountTopK<V>
where
    V: std::hash::Hash + Eq + Clone + Ord,
{
    pub(crate) fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), entries: HashMap::new() }
    }

    #[cfg(test)]
    pub(crate) fn record(&mut self, key: V, value: u64) {
        let entry = self.entries.entry(key).or_insert(0);
        *entry = entry.saturating_add(value);
    }

    /// 按计数降序返回 top-k(计数相同按 key 升序,保证确定性)。
    pub(crate) fn top(&self) -> Vec<(V, u64)> {
        let mut refs: Vec<(&V, u64)> = self.entries.iter().map(|(k, &c)| (k, c)).collect();
        let cmp = |a: &(&V, u64), b: &(&V, u64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0));
        if refs.len() > self.cap {
            refs.select_nth_unstable_by(self.cap, cmp);
            refs.truncate(self.cap);
        }
        refs.sort_unstable_by(cmp);
        refs.into_iter().map(|(k, c)| (k.clone(), c)).collect()
    }
}

impl CountTopK<String> {
    #[inline]
    pub(crate) fn record_str(&mut self, key: &str, value: u64) {
        if let Some(count) = self.entries.get_mut(key) {
            *count = count.saturating_add(value);
        } else {
            self.entries.insert(key.to_owned(), value);
        }
    }
}

/// 慢域名累加器:记录 count + 总耗时,读取/驱逐时按平均耗时截断 top-k。
#[derive(Debug, Clone)]
pub(crate) struct SlowTopK<V> {
    cap: usize,
    entries: HashMap<V, (u64, u64)>,
}

impl<V> SlowTopK<V>
where
    V: std::hash::Hash + Eq + Clone + Ord,
{
    pub(crate) fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), entries: HashMap::new() }
    }

    #[cfg(test)]
    pub(crate) fn record(&mut self, key: V, duration_ms: u64) {
        let entry = self.entries.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(duration_ms);
    }

    /// 按平均耗时降序返回 top-k(返回 (key, count, sum_duration_ms))。
    pub(crate) fn top(&self) -> Vec<(V, u64, u64)> {
        let mut refs: Vec<(&V, u64, u64)> =
            self.entries.iter().map(|(k, &(c, s))| (k, c, s)).collect();
        let cmp = |a: &(&V, u64, u64), b: &(&V, u64, u64)| {
            avg_duration((b.1, b.2))
                .partial_cmp(&avg_duration((a.1, a.2)))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(b.0))
        };
        if refs.len() > self.cap {
            refs.select_nth_unstable_by(self.cap, cmp);
            refs.truncate(self.cap);
        }
        refs.sort_unstable_by(cmp);
        refs.into_iter().map(|(k, c, s)| (k.clone(), c, s)).collect()
    }
}

impl SlowTopK<String> {
    #[inline]
    pub(crate) fn record_str(&mut self, key: &str, duration_ms: u64) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(duration_ms);
        } else {
            self.entries.insert(key.to_owned(), (1, duration_ms));
        }
    }
}

#[inline]
pub(crate) fn avg_duration((count, sum): (u64, u64)) -> f64 {
    if count == 0 { 0.0 } else { sum as f64 / count as f64 }
}

/// 一个 (flow_id, 分钟) 的预聚合行,由 DNS writer 从原始行批次构建后追加写入。
/// 同一 `bucket_time` 允许多行(不同批次各自成行),读侧逐行合并
/// (SUM 计数 + 直方图合并 + top union);`report_time` 为批内最后一条 metric 的
/// 完整时间，多个批次可以在同一毫秒结束。
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "metric-persistent"), allow(dead_code))]
pub(crate) struct DnsBucketRow {
    pub flow_id: u32,
    pub bucket_time: u64,
    pub report_time: u64,
    pub counts: DnsCounters,
    pub latency: Histogram<u64>,
    pub top_domains: Vec<(String, u64)>,
    pub top_clients: Vec<(String, u64)>,
    pub top_blocked: Vec<(String, u64)>,
    pub slowest: Vec<(String, u64, u64)>,
}

/// 单批桶行每维 top 的持久化上界:远大于读侧 top-10 输出,保留跨批累积能力。
/// 截断后的 dashboard top 为近似统计;原始行仍保留,供后续精确统计 API 查询,
/// 当前桶查询不会自动回查原始行。
const BATCH_TOP_K: usize = 50;

/// 批内 (flow_id, 分钟) 聚合中间态:计数/延迟全量统计,top 在输出时截断到
/// 宽松上界 `BATCH_TOP_K`;桶读侧的 top 为近似统计,精确统计留给后续 API。
#[derive(Debug)]
struct BatchAggregate {
    flow_id: u32,
    bucket_time: u64,
    counts: DnsCounters,
    latency: Histogram<u64>,
    top_domains: CountTopK<String>,
    top_clients: CountTopK<String>,
    top_blocked: CountTopK<String>,
    slowest: SlowTopK<String>,
    last_report_time: u64,
}

impl BatchAggregate {
    fn new(flow_id: u32, bucket_time: u64) -> Self {
        Self {
            flow_id,
            bucket_time,
            counts: DnsCounters::default(),
            latency: Histogram::<u64>::new(3).expect("create dns batch latency histogram"),
            top_domains: CountTopK::new(BATCH_TOP_K),
            top_clients: CountTopK::new(BATCH_TOP_K),
            top_blocked: CountTopK::new(BATCH_TOP_K),
            slowest: SlowTopK::new(BATCH_TOP_K),
            last_report_time: 0,
        }
    }

    /// 与内存窗口一致的计数语义(状态分类/有效查询/延迟排除)。
    fn ingest(&mut self, metric: &DnsMetric) {
        self.counts.record(metric);
        self.last_report_time = self.last_report_time.max(metric.report_time);

        self.top_domains.record_str(&metric.domain, 1);
        let ip_str = clean_ip_string(&metric.src_ip);
        self.top_clients.record_str(&ip_str, 1);
        if metric.status == DnsOutcome::Block {
            self.top_blocked.record_str(&metric.domain, 1);
        }

        // 仅 Normal/NxDomain 计入延迟与慢域名。
        if matches!(metric.status, DnsOutcome::Normal | DnsOutcome::NxDomain) {
            self.slowest.record_str(&metric.domain, u64::from(metric.duration_ms));
            let _ = self.latency.record(u64::from(metric.duration_ms.max(1)));
        }
    }

    fn into_row(self) -> DnsBucketRow {
        DnsBucketRow {
            flow_id: self.flow_id,
            bucket_time: self.bucket_time,
            report_time: self.last_report_time,
            counts: self.counts,
            latency: self.latency,
            top_domains: self.top_domains.top(),
            top_clients: self.top_clients.top(),
            top_blocked: self.top_blocked.top(),
            slowest: self.slowest.top(),
        }
    }
}

/// 从一批原始行构建 1m 桶行(DNS writer 同批落库,桶的唯一数据源)。
///
/// 按 (flow_id, 分钟) 分组,计数/延迟全量统计,top 截断到 `BATCH_TOP_K`
/// (dashboard 的 top 为近似统计);同一分钟由多个批次各自成行,
/// 读侧逐行合并(SUM 计数 + 直方图合并 + top union),与原始行 SQL 聚合语义一致。
pub(crate) fn dns_bucket_rows_from_batch(metrics: &[DnsMetric]) -> Vec<DnsBucketRow> {
    let mut aggregates: HashMap<(u32, u64), BatchAggregate> = HashMap::new();
    for metric in metrics {
        let bucket_time = minute_start(metric.report_time);
        let aggregate = aggregates
            .entry((metric.flow_id, bucket_time))
            .or_insert_with(|| BatchAggregate::new(metric.flow_id, bucket_time));
        aggregate.ingest(metric);
    }

    let mut rows: Vec<DnsBucketRow> =
        aggregates.into_values().map(BatchAggregate::into_row).collect();
    rows.sort_by(|a, b| a.flow_id.cmp(&b.flow_id).then_with(|| a.bucket_time.cmp(&b.bucket_time)));
    rows
}

/// 可合并的摘要片段:DB 桶行聚合出的摘要在此合并(读侧中间态)。
#[derive(Debug, Clone)]
pub(crate) struct DnsSummaryParts {
    pub counts: DnsCounters,
    pub latency: Histogram<u64>,
    pub top_domains: HashMap<String, u64>,
    pub top_clients: HashMap<String, u64>,
    pub top_blocked: HashMap<String, u64>,
    /// domain → (count, sum_duration_ms),仅 Normal/NxDomain。
    pub slowest: HashMap<String, (u64, u64)>,
}

impl Default for DnsSummaryParts {
    fn default() -> Self {
        Self {
            counts: DnsCounters::default(),
            latency: Histogram::<u64>::new(3).expect("create dns latency histogram"),
            top_domains: HashMap::new(),
            top_clients: HashMap::new(),
            top_blocked: HashMap::new(),
            slowest: HashMap::new(),
        }
    }
}

fn merge_count_map(target: &mut HashMap<String, u64>, source: &HashMap<String, u64>) {
    for (key, &count) in source {
        if let Some(existing) = target.get_mut(key.as_str()) {
            *existing = existing.saturating_add(count);
        } else {
            target.insert(key.clone(), count);
        }
    }
}

#[cfg(test)]
pub(crate) fn merge_top_pairs(map: &mut HashMap<String, u64>, pairs: &[(String, u64)]) {
    for (key, count) in pairs {
        if let Some(existing) = map.get_mut(key.as_str()) {
            *existing = existing.saturating_add(*count);
        } else {
            map.insert(key.clone(), *count);
        }
    }
}

#[cfg(test)]
pub(crate) fn merge_slow_pairs(
    map: &mut HashMap<String, (u64, u64)>,
    pairs: &[(String, u64, u64)],
) {
    for (key, count, sum) in pairs {
        if let Some(entry) = map.get_mut(key.as_str()) {
            entry.0 = entry.0.saturating_add(*count);
            entry.1 = entry.1.saturating_add(*sum);
        } else {
            map.insert(key.clone(), (*count, *sum));
        }
    }
}

impl DnsSummaryParts {
    /// Merge counts, latency samples and ranking contributions across minute buckets.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn merge(&mut self, other: &DnsSummaryParts) {
        self.counts.merge(&other.counts);
        let _ = self.latency.add(&other.latency);
        merge_count_map(&mut self.top_domains, &other.top_domains);
        merge_count_map(&mut self.top_clients, &other.top_clients);
        merge_count_map(&mut self.top_blocked, &other.top_blocked);
        for (key, &(count, sum)) in &other.slowest {
            if let Some(entry) = self.slowest.get_mut(key.as_str()) {
                entry.0 = entry.0.saturating_add(count);
                entry.1 = entry.1.saturating_add(sum);
            } else {
                self.slowest.insert(key.clone(), (count, sum));
            }
        }
    }

    /// 合并持久化桶行(dns_metrics_1m 每行 + 对应 top 行;仅测试使用,
    /// 生产读侧由 sqlite 查询直接合并)。
    #[cfg(test)]
    pub(crate) fn merge_bucket_row(&mut self, row: &DnsBucketRow) {
        self.counts.merge(&row.counts);
        let _ = self.latency.add(&row.latency);
        merge_top_pairs(&mut self.top_domains, &row.top_domains);
        merge_top_pairs(&mut self.top_clients, &row.top_clients);
        merge_top_pairs(&mut self.top_blocked, &row.top_blocked);
        merge_slow_pairs(&mut self.slowest, &row.slowest);
    }

    /// 已记录延迟样本的均值(ms);无样本时为 0。
    #[cfg(all(test, feature = "metric-persistent"))]
    pub(crate) fn avg_duration_ms(&self) -> f64 {
        if self.latency.is_empty() { 0.0 } else { self.latency.mean() }
    }

    /// 组装首页内存窗口的轻量摘要(计数 + 延迟分位数)。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn into_lightweight_response(self) -> DnsLightweightSummaryResponse {
        build_lightweight_response(&self.counts, &self.latency)
    }

    /// 组装完整摘要(计数 + 延迟分位数 + top 列表)。
    pub(crate) fn into_summary_response(self) -> DnsSummaryResponse {
        let record_count = self.latency.len();
        let entry = |items: Vec<(String, u64)>| {
            items
                .into_iter()
                .map(|(name, count)| DnsStatEntry { name, count: to_usize(count), value: None })
                .collect()
        };
        let slowest_entries = self
            .ranked_slowest(10)
            .into_iter()
            .map(|(name, count, sum)| DnsStatEntry {
                name,
                count: to_usize(count),
                value: Some(sum as f64 / count as f64),
            })
            .collect();
        DnsSummaryResponse {
            total_queries: to_usize(self.counts.total_queries),
            total_effective_queries: to_usize(self.counts.total_effective_queries),
            cache_hit_count: to_usize(self.counts.cache_hit_count),
            hit_count_v4: to_usize(self.counts.hit_count_v4),
            hit_count_v6: to_usize(self.counts.hit_count_v6),
            hit_count_other: to_usize(self.counts.hit_count_other),
            total_v4: to_usize(self.counts.total_v4),
            total_v6: to_usize(self.counts.total_v6),
            total_other: to_usize(self.counts.total_other),
            block_count: to_usize(self.counts.block_count),
            filter_count: to_usize(self.counts.filter_count),
            nxdomain_count: to_usize(self.counts.nxdomain_count),
            error_count: to_usize(self.counts.error_count),
            avg_duration_ms: if record_count == 0 { 0.0 } else { self.latency.mean() },
            p50_duration_ms: quantile_or_zero(&self.latency, 0.50),
            p95_duration_ms: quantile_or_zero(&self.latency, 0.95),
            p99_duration_ms: quantile_or_zero(&self.latency, 0.99),
            max_duration_ms: if record_count == 0 { 0.0 } else { self.latency.max() as f64 },
            top_clients: entry(self.ranked_top(&self.top_clients, 10)),
            top_domains: entry(self.ranked_top(&self.top_domains, 10)),
            top_blocked: entry(self.ranked_top(&self.top_blocked, 10)),
            slowest_domains: slowest_entries,
        }
    }

    /// 按计数降序返回 top-n 条目。
    pub(crate) fn ranked_top(
        &self,
        map: &HashMap<String, u64>,
        limit: usize,
    ) -> Vec<(String, u64)> {
        if limit == 0 || map.is_empty() {
            return Vec::new();
        }
        let mut refs: Vec<(&str, u64)> = map.iter().map(|(k, &v)| (k.as_str(), v)).collect();
        let cmp = |a: &(&str, u64), b: &(&str, u64)| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0));
        if refs.len() > limit {
            refs.select_nth_unstable_by(limit, cmp);
            refs.truncate(limit);
        }
        refs.sort_unstable_by(cmp);
        refs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }

    /// 按加权平均耗时降序返回 top-n 慢域名,总数 > 2 才入选(与 sqlite HAVING c > 2 一致)。
    pub(crate) fn ranked_slowest(&self, limit: usize) -> Vec<(String, u64, u64)> {
        if limit == 0 || self.slowest.is_empty() {
            return Vec::new();
        }
        let mut refs: Vec<(&str, u64, u64)> = self
            .slowest
            .iter()
            .filter(|(_, (count, _))| *count > 2)
            .map(|(k, &(count, sum))| (k.as_str(), count, sum))
            .collect();
        let cmp = |a: &(&str, u64, u64), b: &(&str, u64, u64)| {
            avg_duration((b.1, b.2))
                .partial_cmp(&avg_duration((a.1, a.2)))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(b.0))
        };
        if refs.len() > limit {
            refs.select_nth_unstable_by(limit, cmp);
            refs.truncate(limit);
        }
        refs.sort_unstable_by(cmp);
        refs.into_iter().map(|(k, c, s)| (k.to_owned(), c, s)).collect()
    }
}

pub(crate) fn build_lightweight_response(
    counts: &DnsCounters,
    latency: &Histogram<u64>,
) -> DnsLightweightSummaryResponse {
    let record_count = latency.len();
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
        avg_duration_ms: if record_count == 0 { 0.0 } else { latency.mean() },
        p50_duration_ms: quantile_or_zero(latency, 0.50),
        p95_duration_ms: quantile_or_zero(latency, 0.95),
        p99_duration_ms: quantile_or_zero(latency, 0.99),
        max_duration_ms: if record_count == 0 { 0.0 } else { latency.max() as f64 },
    }
}

#[inline]
pub(crate) fn quantile_or_zero(latency: &Histogram<u64>, quantile: f64) -> f64 {
    if latency.is_empty() { 0.0 } else { latency.value_at_quantile(quantile) as f64 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn dns_metric(
        flow_id: u32,
        domain: &str,
        query_type: &str,
        status: DnsOutcome,
        report_time: u64,
        duration_ms: u32,
    ) -> DnsMetric {
        DnsMetric {
            flow_id,
            domain: domain.to_string(),
            query_type: query_type.to_string(),
            response_code: "NOERROR".to_string(),
            status,
            report_time,
            duration_ms,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, flow_id as u8)),
            answers: Vec::new(),
        }
    }

    #[test]
    fn minute_end_saturates_near_u64_max() {
        assert_eq!(minute_end(0), 0);
        assert_eq!(minute_end(1), MINUTE_MS);
        assert_eq!(minute_end(MINUTE_MS), MINUTE_MS);
        assert_eq!(minute_end(u64::MAX), u64::MAX);
        assert_eq!(minute_end(u64::MAX - 10), u64::MAX);
    }

    #[test]
    fn counters_record_matches_effective_semantics() {
        let mut counters = DnsCounters::default();
        for (domain, qtype, status, duration) in [
            ("a", "A", DnsOutcome::Normal, 10),
            ("b", "A", DnsOutcome::Hit, 20),
            ("c", "AAAA", DnsOutcome::Normal, 30),
            ("d", "TXT", DnsOutcome::Block, 40),
            ("e", "A", DnsOutcome::NxDomain, 50),
            ("f", "AAAA", DnsOutcome::Local, 60),
            ("g", "A", DnsOutcome::Error, 70),
            ("h", "A", DnsOutcome::Filter, 80),
        ] {
            counters.record(&dns_metric(1, domain, qtype, status, 100_000, duration));
        }
        assert_eq!(counters.total_queries, 8);
        assert_eq!(counters.cache_hit_count, 1);
        assert_eq!(counters.total_effective_queries, 5);
        assert_eq!(counters.total_v4, 3);
        assert_eq!(counters.hit_count_v4, 1);
        assert_eq!(counters.total_v6, 2);
        assert_eq!(counters.total_other, 0);
        assert_eq!(counters.block_count, 1);
        assert_eq!(counters.filter_count, 1);
        assert_eq!(counters.nxdomain_count, 1);
        assert_eq!(counters.error_count, 1);
    }

    #[test]
    fn stale_answers_count_as_cache_hits_without_latency() {
        let batch: Vec<_> = ["A", "AAAA", "TXT"]
            .map(|qtype| dns_metric(1, "a", qtype, DnsOutcome::Stale, 100_000, 1))
            .into();
        let row = dns_bucket_rows_from_batch(&batch).remove(0);
        assert_eq!(row.counts.cache_hit_count, 3);
        assert_eq!(row.counts.total_effective_queries, 3);
        assert_eq!(
            (row.counts.hit_count_v4, row.counts.hit_count_v6, row.counts.hit_count_other),
            (1, 1, 1)
        );
        assert!(row.latency.is_empty());
    }

    #[test]
    fn counters_merge_sums_each_field() {
        let mut left = DnsCounters::default();
        left.record(&dns_metric(1, "a", "A", DnsOutcome::Normal, 1, 10));
        left.record(&dns_metric(1, "b", "A", DnsOutcome::Block, 2, 10));
        let mut right = DnsCounters::default();
        right.record(&dns_metric(1, "c", "AAAA", DnsOutcome::Hit, 3, 10));
        left.merge(&right);
        assert_eq!(left.total_queries, 3);
        assert_eq!(left.total_effective_queries, 2);
        assert_eq!(left.block_count, 1);
        assert_eq!(left.cache_hit_count, 1);
    }

    #[test]
    fn count_top_k_returns_sorted_top_capped_at_k() {
        let mut top = CountTopK::new(3);
        for (domain, count) in [("a", 1u64), ("b", 5), ("c", 3), ("d", 2), ("e", 4)] {
            for _ in 0..count {
                top.record(domain.to_string(), 1);
            }
        }
        let items = top.top();
        assert_eq!(items, vec![("b".to_string(), 5), ("e".to_string(), 4), ("c".to_string(), 3)]);
    }

    #[test]
    fn count_top_k_incremental_hot_keys_accumulate() {
        // 回归:逐条到达的热点键不得在满桶时被逐条淘汰。
        let mut top = CountTopK::new(2);
        for _ in 0..10 {
            top.record("hot".to_string(), 1);
        }
        for _ in 0..3 {
            top.record("warm".to_string(), 1);
        }
        for _ in 0..2 {
            top.record("cold".to_string(), 1);
        }
        let items = top.top();
        assert_eq!(items, vec![("hot".to_string(), 10), ("warm".to_string(), 3)]);
    }

    #[test]
    fn slow_top_k_ranks_by_avg_duration() {
        let mut top = SlowTopK::new(10);
        top.record("slow".to_string(), 900);
        top.record("fast".to_string(), 10);
        top.record("fast".to_string(), 10);
        let items = top.top();
        assert_eq!(items[0], ("slow".to_string(), 1, 900));
        assert_eq!(items[1], ("fast".to_string(), 2, 20));
    }

    #[test]
    fn parts_merge_combines_counts_latency_and_tops() {
        let mut left = DnsSummaryParts::default();
        let mut right = DnsSummaryParts::default();
        left.counts.record(&dns_metric(1, "a", "A", DnsOutcome::Normal, 1, 100));
        right.counts.record(&dns_metric(1, "b", "A", DnsOutcome::Normal, 2, 200));
        let _ = left.latency.record(100);
        let _ = right.latency.record(200);
        left.top_domains.insert("a".to_string(), 1);
        right.top_domains.insert("a".to_string(), 1);
        right.top_domains.insert("b".to_string(), 1);
        left.merge(&right);
        assert_eq!(left.counts.total_queries, 2);
        assert_eq!(left.top_domains.get("a"), Some(&2));
        assert_eq!(left.top_domains.get("b"), Some(&1));
        let response = left.into_lightweight_response();
        assert_eq!(response.total_queries, 2);
        assert_eq!(response.avg_duration_ms, 150.0);
        assert_eq!(response.max_duration_ms, 200.0);
    }

    #[test]
    fn parts_ranked_slowest_filters_total_count_le_two() {
        let mut parts = DnsSummaryParts::default();
        parts.slowest.insert("one-shot".to_string(), (1, 900));
        parts.slowest.insert("repeated".to_string(), (3, 600));
        let ranked = parts.ranked_slowest(10);
        assert_eq!(ranked, vec![("repeated".to_string(), 3, 600)]);
    }

    #[test]
    fn bucket_row_merges_into_parts() {
        let mut row = DnsBucketRow {
            flow_id: 1,
            bucket_time: 100_000,
            report_time: 100_059,
            counts: DnsCounters::default(),
            latency: Histogram::<u64>::new(3).expect("create dns latency histogram"),
            top_domains: Vec::new(),
            top_clients: Vec::new(),
            top_blocked: Vec::new(),
            slowest: Vec::new(),
        };
        row.counts.record(&dns_metric(1, "a", "A", DnsOutcome::Normal, 100_010, 10));
        let _ = row.latency.record(10);
        row.top_domains.push(("a".to_string(), 1));
        row.slowest.push(("a".to_string(), 1, 10));

        let mut parts = DnsSummaryParts::default();
        parts.merge_bucket_row(&row);
        assert_eq!(parts.counts.total_queries, 1);
        assert_eq!(parts.top_domains.get("a"), Some(&1));
        let response = parts.into_lightweight_response();
        assert_eq!(response.avg_duration_ms, 10.0);
    }

    #[test]
    fn batch_rows_aggregate_per_flow_and_minute() {
        let metrics = vec![
            dns_metric(1, "a.com", "A", DnsOutcome::Normal, 60_000, 10),
            dns_metric(1, "a.com", "A", DnsOutcome::Block, 60_030, 5),
            dns_metric(1, "a.com", "AAAA", DnsOutcome::Normal, 120_000, 20),
            dns_metric(2, "b.com", "A", DnsOutcome::Normal, 60_010, 30),
        ];
        let rows = dns_bucket_rows_from_batch(&metrics);
        // 按 (flow_id, bucket_time) 排序:flow1 的两个分钟 + flow2 的一个分钟。
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows.iter().map(|row| (row.flow_id, row.bucket_time)).collect::<Vec<_>>(),
            vec![(1, 60_000), (1, 120_000), (2, 60_000)]
        );

        let flow1_min0 = &rows[0];
        assert_eq!(flow1_min0.counts.total_queries, 2, "same-minute metrics merged");
        assert_eq!(flow1_min0.counts.block_count, 1);
        assert_eq!(flow1_min0.report_time, 60_030, "row carries the batch's last metric time");
        assert_eq!(flow1_min0.top_domains, vec![("a.com".to_string(), 2)]);
        assert_eq!(flow1_min0.top_blocked, vec![("a.com".to_string(), 1)]);
        assert_eq!(flow1_min0.slowest, vec![("a.com".to_string(), 1, 10)]);

        let flow1_min1 = &rows[1];
        assert_eq!(flow1_min1.counts.total_queries, 1);
        assert_eq!(flow1_min1.counts.total_v6, 1);
        assert_eq!(flow1_min1.report_time, 120_000);

        let flow2 = &rows[2];
        assert_eq!(flow2.counts.total_queries, 1);
        assert_eq!(flow2.top_clients, vec![("10.0.0.2".to_string(), 1)]);
    }

    #[test]
    fn batch_rows_cap_tops_at_loose_bound() {
        // 高基数突发:一批 60 个不同域名/IP,top 截断到 BATCH_TOP_K,计数不受影响。
        let metrics: Vec<DnsMetric> = (0..60)
            .map(|index| {
                let mut metric = dns_metric(
                    1,
                    &format!("d{}.com", index),
                    "A",
                    DnsOutcome::Normal,
                    100_000 + index as u64,
                    10,
                );
                metric.src_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, index as u8));
                metric
            })
            .collect();
        let rows = dns_bucket_rows_from_batch(&metrics);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].top_domains.len(), 50, "top domains capped at loose bound");
        assert_eq!(rows[0].top_clients.len(), 50, "top clients capped at loose bound");
        assert_eq!(rows[0].slowest.len(), 50, "slowest capped at loose bound");
        assert_eq!(rows[0].counts.total_queries, 60, "counts stay exact");
        // 所有并列条目的计数一致;此处仅验证截断后的计数未被改写。
        assert!(rows[0].top_domains.iter().all(|(_, count)| *count == 1));
    }

    #[test]
    fn clean_ip_string_normalizes_mapped_ipv6() {
        assert_eq!(clean_ip_string(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), "10.0.0.1");
        let mapped = Ipv4Addr::new(192, 0, 2, 128).to_ipv6_mapped();
        assert_eq!(clean_ip_string(&IpAddr::V6(mapped)), "192.0.2.128");
        assert_eq!(clean_ip_string(&IpAddr::V6("2001:db8::1".parse().unwrap())), "2001:db8::1");
    }
}
