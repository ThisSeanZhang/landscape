use std::sync::{Arc, Mutex};

use landscape_common::domain::flow::{DnsResultSink, FlowMarkInfo};

use crate::maps::{LandscapeMapPath, flow_dns, route::cache::RouteCache};

/// eBPF-backed [`DnsResultSink`]: writes DNS answers into the flow-dns mark
/// maps and keeps the LAN route cache in sync.
pub struct EbpfDnsResultSink {
    paths: Arc<LandscapeMapPath>,
    route_cache: Arc<RouteCache>,
    /// Serializes flow-dns map updates with selective LAN route-cache
    /// invalidation so concurrent DNS answers cannot observe a newly written
    /// mark and return before stale route-cache entries for that IP are
    /// cleared, nor race with inner-map replacement in `refresh_dns_marks`.
    sync_lock: Mutex<()>,
}

impl EbpfDnsResultSink {
    pub fn new(paths: Arc<LandscapeMapPath>, route_cache: Arc<RouteCache>) -> Self {
        Self { paths, route_cache, sync_lock: Mutex::new(()) }
    }
}

impl DnsResultSink for EbpfDnsResultSink {
    fn record_dns_answer(&self, flow_id: u32, marks: Vec<FlowMarkInfo>) {
        if marks.is_empty() {
            return;
        }
        let _guard = self.sync_lock.lock().unwrap_or_else(|err| err.into_inner());
        let changed_ips = flow_dns::update_flow_dns_rule(&self.paths, flow_id, marks);
        if !changed_ips.is_empty() {
            let invalidated = self.route_cache.invalidate_lan_for_remote_ips(&changed_ips);
            tracing::debug!(
                flow_id,
                changed_ips = changed_ips.len(),
                invalidated,
                "selectively invalidated LAN route cache slots after DNS mark update"
            );
        }
    }

    fn refresh_dns_marks(&self, flow_id: u32, marks: Vec<FlowMarkInfo>) {
        let _guard = self.sync_lock.lock().unwrap_or_else(|err| err.into_inner());
        flow_dns::refreash_flow_dns_inner_map(&self.paths, flow_id, marks);
        // Replacing the whole inner map can drop previously present marks that
        // do not appear in `marks`; O(1) `lan_gen` invalidation guarantees no
        // stale LAN verdict survives even if a caller skips `rebuild_route_cache()`.
        // Callers such as `CacheHandle::refresh_marks()` that also call
        // `rebuild_route_cache()` immediately afterward only trigger an extra
        // nanosecond-scale idempotent `lan_gen` bump while preserving `WAN_PIN`.
        self.route_cache.invalidate_lan();
    }

    fn rebuild_route_cache(&self) {
        self.route_cache.invalidate_lan();
    }
}
