use std::sync::Arc;

use landscape_common::domain::flow::{DnsResultSink, FlowMarkInfo};

use crate::maps::{LandscapeMapPath, flow_dns, route::cache::RouteCache};

/// eBPF-backed [`DnsResultSink`]: writes DNS answers into the flow-dns mark
/// maps and keeps the LAN route cache in sync.
pub struct EbpfDnsResultSink {
    paths: Arc<LandscapeMapPath>,
    route_cache: Arc<RouteCache>,
}

impl EbpfDnsResultSink {
    pub fn new(paths: Arc<LandscapeMapPath>, route_cache: Arc<RouteCache>) -> Self {
        Self { paths, route_cache }
    }
}

impl DnsResultSink for EbpfDnsResultSink {
    fn record_dns_answer(&self, flow_id: u32, marks: Vec<FlowMarkInfo>) {
        flow_dns::update_flow_dns_rule(&self.paths, flow_id, marks);
    }

    fn refresh_dns_marks(&self, flow_id: u32, marks: Vec<FlowMarkInfo>) {
        flow_dns::refreash_flow_dns_inner_map(&self.paths, flow_id, marks);
    }

    fn rebuild_route_cache(&self) {
        self.route_cache.invalidate_lan();
    }
}
