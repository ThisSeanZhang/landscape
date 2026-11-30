use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use landscape_common::domain::dns::{
    config::DnsUpstreamConfig,
    error::DnsServiceError,
    redirect::{DNSRedirectRule, DynamicDnsRedirectBatch},
    rule::DNSRuleConfig,
};

/// One flow's complete runtime input: rules plus the redirect and upstream
/// configs they resolve against.
#[derive(Debug, Clone)]
pub struct FlowConfigBundle {
    pub rules: Vec<DNSRuleConfig>,
    pub redirects: Vec<DNSRedirectRule>,
    pub dynamic_redirects: Vec<DynamicDnsRedirectBatch>,
    pub upstreams: Vec<DnsUpstreamConfig>,
}

/// Port used by the DNS coordinator to load runtime configuration. The
/// application layer implements it over its database-backed config services;
/// `landscape-dns` never depends on the database.
#[async_trait]
pub trait DnsConfigSource: Send + Sync {
    async fn all_flow_rules(&self) -> Result<HashMap<u32, Vec<DNSRuleConfig>>, DnsServiceError>;

    async fn flow_rules(&self, flow_id: u32) -> Result<Vec<DNSRuleConfig>, DnsServiceError>;

    async fn flow_bundle(
        &self,
        flow_id: u32,
        rules: Vec<DNSRuleConfig>,
    ) -> Result<FlowConfigBundle, DnsServiceError>;

    async fn redirect_flow_ids(&self) -> Result<HashSet<u32>, DnsServiceError>;

    async fn dynamic_redirect_flow_ids(&self) -> Result<HashSet<u32>, DnsServiceError>;
}
