use std::sync::Arc;

use landscape_common::flow::{DnsResultSink, FlowMarkInfo};

use crate::maps::{LandscapeMapPath, flow_dns, route};

/// eBPF-backed [`DnsResultSink`]: writes DNS answers into the flow-dns mark
/// maps and keeps the LAN route cache in sync.
pub struct EbpfDnsResultSink {
    paths: Arc<LandscapeMapPath>,
}

impl EbpfDnsResultSink {
    pub fn new(paths: Arc<LandscapeMapPath>) -> Self {
        Self { paths }
    }
}

impl DnsResultSink for EbpfDnsResultSink {
    fn record_dns_answer(&self, flow_id: u32, marks: Vec<FlowMarkInfo>) {
        let changed_ips = flow_dns::update_flow_dns_rule(&self.paths, flow_id, marks);
        if !changed_ips.is_empty() {
            route::cache::invalidate_lan_route_cache_for_remote_ips(&self.paths, &changed_ips);
        }
    }

    fn refresh_dns_marks(&self, flow_id: u32, marks: Vec<FlowMarkInfo>) {
        flow_dns::refreash_flow_dns_inner_map(&self.paths, flow_id, marks);
        // This replaces the whole mark table, so marks that disappeared
        // cannot be derived from `marks` alone. Callers already pair this
        // with `rebuild_route_cache()`, which clears all verdicts.
    }

    fn rebuild_route_cache(&self) {
        route::cache::recreate_route_lan_cache_inner_map(&self.paths);
    }
}
