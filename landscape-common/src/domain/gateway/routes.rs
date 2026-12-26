//! Immutable routing state prepared before a rule update is published.
//!
//! A single snapshot contains HTTP and SNI routes. Request handlers only match
//! compiled routes and choose an upstream; they never interpret stored config.

mod index;

use index::{DomainIndex, PathIndex};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

use crate::domain::gateway::{
    ClientIpHeaderPolicy, GatewayRuleConfigError, HealthCheckConfig, HttpUpstreamConfig,
    HttpUpstreamMatchRule, HttpUpstreamRuleConfig, HttpUpstreamTarget, LoadBalanceMethod,
    PathRewriteMode, ProxyHeaderConflictMode,
};
use http::{HeaderName, HeaderValue};

pub type SharedGatewayRoutes = Arc<GatewayRoutes>;

pub struct GatewayRoutes {
    current: arc_swap::ArcSwap<CompiledGatewayRoutes>,
    changed: tokio::sync::watch::Sender<()>,
}

impl GatewayRoutes {
    pub fn new(initial: CompiledGatewayRoutes) -> Self {
        Self {
            current: arc_swap::ArcSwap::from_pointee(initial),
            changed: tokio::sync::watch::Sender::new(()),
        }
    }

    pub fn load(&self) -> arc_swap::Guard<Arc<CompiledGatewayRoutes>> {
        self.current.load()
    }

    pub fn load_full(&self) -> Arc<CompiledGatewayRoutes> {
        self.current.load_full()
    }

    pub fn store(&self, next: Arc<CompiledGatewayRoutes>) {
        self.current.store(next);
        self.changed.send_replace(());
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HealthEndpoint {
    pub address: String,
    pub port: u16,
    pub policy: HealthCheckConfig,
}

#[derive(Debug, Default)]
pub struct CompiledGatewayRoutes {
    rule_count: usize,
    hosts: Vec<CompiledHostRule>,
    host_domains: DomainIndex<usize>,
    legacy: Vec<Arc<CompiledHttpRoute>>,
    legacy_domains: DomainIndex<PathIndex>,
    hostless: PathIndex,
    sni: Vec<Arc<CompiledSniRoute>>,
    sni_domains: DomainIndex<usize>,
}

#[derive(Debug)]
struct CompiledHostRule {
    default: Arc<CompiledHttpRoute>,
    paths: Vec<Arc<CompiledHttpRoute>>,
    prefixes: PathIndex,
}

#[derive(Debug)]
pub struct CompiledHttpRoute {
    pub rule_name: String,
    pub upstream: CompiledUpstream,
    pub rewrite_mode: PathRewriteMode,
    pub matched_prefix: Option<String>,
}

#[derive(Debug)]
pub struct CompiledSniRoute {
    pub rule_name: String,
    pub upstream: CompiledUpstream,
}

#[derive(Debug)]
pub struct CompiledUpstream {
    pub health_endpoints: Vec<HealthEndpoint>,
    pub targets: Vec<HttpUpstreamTarget>,
    pub load_balance: LoadBalanceMethod,
    pub request_headers: Vec<CompiledRequestHeader>,
    pub header_conflict_mode: ProxyHeaderConflictMode,
    pub client_ip_headers: ClientIpHeaderPolicy,
}

#[derive(Debug)]
pub struct CompiledRequestHeader {
    pub name: HeaderName,
    pub value: HeaderValue,
}

impl CompiledUpstream {
    fn compile(upstream: &HttpUpstreamConfig) -> Result<Self, GatewayRuleConfigError> {
        for target in &upstream.targets {
            let host = target.connection_host();
            // Scoped IPv6 literals retain their interface for the socket lookup.
            let (ip, scope) = host.split_once('%').unwrap_or((host, ""));
            if target.port == 0
                || host.is_empty()
                || host.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '\0' | '[' | ']'))
                || (host.contains(':')
                    && (ip.parse::<std::net::Ipv6Addr>().is_err()
                        || (host.contains('%') && scope.is_empty())))
            {
                return Err(GatewayRuleConfigError::InvalidUpstreamEndpoint);
            }
        }
        let mut health_endpoints = Vec::new();
        if let Some(policy) = &upstream.health_check {
            let now = std::time::Instant::now();
            if policy.healthy_threshold == 0
                || policy.unhealthy_threshold == 0
                || [policy.interval_secs, policy.timeout_secs]
                    .into_iter()
                    .any(|s| s == 0 || now.checked_add(std::time::Duration::from_secs(s)).is_none())
            {
                return Err(GatewayRuleConfigError::InvalidHealthCheck);
            }
            health_endpoints.extend(upstream.targets.iter().map(|target| HealthEndpoint {
                address: target.connection_host().to_owned(),
                port: target.port,
                policy: policy.clone(),
            }));
        }
        let request_headers = upstream
            .request_headers
            .iter()
            .map(|header| {
                let name = HeaderName::from_bytes(header.name.as_bytes()).map_err(|_| {
                    GatewayRuleConfigError::InvalidHeaderName { name: header.name.clone() }
                })?;
                let value = HeaderValue::from_str(&header.value).map_err(|_| {
                    GatewayRuleConfigError::InvalidHeaderValue { name: header.name.clone() }
                })?;
                Ok(CompiledRequestHeader { name, value })
            })
            .collect::<Result<Vec<_>, GatewayRuleConfigError>>()?;
        Ok(Self {
            health_endpoints,
            targets: upstream.targets.clone(),
            load_balance: upstream.load_balance.clone(),
            request_headers,
            header_conflict_mode: upstream.header_conflict_mode.clone(),
            client_ip_headers: upstream.client_ip_headers.clone(),
        })
    }
}

impl CompiledGatewayRoutes {
    /// Prepare the whole candidate without changing the active snapshot.
    /// Disabled rules are checked too, but do not participate in matching.
    pub fn compile(rules: &[HttpUpstreamRuleConfig]) -> Result<Self, GatewayRuleConfigError> {
        let mut compiled = Self { rule_count: rules.len(), ..Self::default() };
        for rule in rules {
            let mut domains =
                rule.domains.iter().filter_map(|d| GatewayDomainPattern::parse(d)).peekable();
            let upstream = CompiledUpstream::compile(&rule.upstream)?;
            let active = if domains.peek().is_none() {
                validate_persisted_domains(rule)?;
                // Only a genuinely empty legacy list denotes a hostless route.
                // Keep old "*." rows readable without publishing routes or probes.
                rule.enable && rule.domains.is_empty()
            } else {
                rule.enable
            };
            match &rule.match_rule {
                HttpUpstreamMatchRule::Host { path_groups } => {
                    let default = Arc::new(CompiledHttpRoute {
                        rule_name: rule.name.clone(),
                        upstream,
                        rewrite_mode: PathRewriteMode::Preserve,
                        matched_prefix: None,
                    });
                    let mut prefixes = PathIndex::default();
                    let mut paths = Vec::with_capacity(path_groups.len());
                    for group in path_groups {
                        let prefix = normalize_prefix(&group.prefix)?;
                        if !prefixes.insert(&prefix, paths.len()) {
                            return Err(GatewayRuleConfigError::DuplicatePathGroupPrefix {
                                prefix: group.prefix.clone(),
                                rule_name: rule.name.clone(),
                            });
                        }
                        paths.push(Arc::new(CompiledHttpRoute {
                            rule_name: rule.name.clone(),
                            upstream: CompiledUpstream::compile(&group.upstream)?,
                            rewrite_mode: group.rewrite_mode.clone(),
                            matched_prefix: Some(prefix),
                        }));
                    }
                    if active {
                        for domain in domains {
                            compiled.host_domains.entry(domain, || compiled.hosts.len());
                        }
                        compiled.hosts.push(CompiledHostRule { default, paths, prefixes });
                    }
                }
                HttpUpstreamMatchRule::SniProxy => {
                    if active {
                        for domain in domains {
                            compiled.sni_domains.entry(domain, || compiled.sni.len());
                        }
                        compiled.sni.push(Arc::new(CompiledSniRoute {
                            rule_name: rule.name.clone(),
                            upstream,
                        }));
                    }
                }
                HttpUpstreamMatchRule::LegacyPathPrefix { prefix } => {
                    let prefix = normalize_prefix(prefix)?;
                    if active {
                        let index = compiled.legacy.len();
                        if rule.domains.is_empty() {
                            compiled.hostless.insert(&prefix, index);
                        } else {
                            for domain in domains {
                                compiled
                                    .legacy_domains
                                    .entry(domain, PathIndex::default)
                                    .insert(&prefix, index);
                            }
                        }
                        compiled.legacy.push(Arc::new(CompiledHttpRoute {
                            rule_name: rule.name.clone(),
                            upstream,
                            rewrite_mode: PathRewriteMode::Preserve,
                            matched_prefix: None,
                        }));
                    }
                }
            }
        }
        Ok(compiled)
    }

    /// Number of source rules, including disabled rules.
    pub fn len(&self) -> usize {
        self.rule_count
    }

    pub fn health_endpoints(&self) -> HashSet<HealthEndpoint> {
        let hosts = self
            .hosts
            .iter()
            .flat_map(|host| std::iter::once(&host.default).chain(&host.paths))
            .map(|route| &route.upstream);
        hosts
            .chain(self.legacy.iter().map(|route| &route.upstream))
            .chain(self.sni.iter().map(|route| &route.upstream))
            .flat_map(|upstream| upstream.health_endpoints.iter().cloned())
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    pub fn match_http_route(
        &self,
        host: Option<&str>,
        path: &str,
    ) -> Option<Arc<CompiledHttpRoute>> {
        if let Some(host) = host.map(normalize_domain) {
            if let Some(index) = self.host_domains.find(host, |&index| Some(index)) {
                let rule = &self.hosts[index];
                let route =
                    rule.prefixes.matches(path).next().map_or(&rule.default, |i| &rule.paths[i]);
                return Some(route.clone());
            }
            if let Some(index) = self.legacy_domains.find(host, |paths| paths.matches(path).min()) {
                return Some(self.legacy[index].clone());
            }
        }
        self.hostless.matches(path).min().map(|index| self.legacy[index].clone())
    }

    pub fn has_sni_routes(&self) -> bool {
        !self.sni.is_empty()
    }

    pub fn match_sni_route(&self, sni: &str) -> Option<Arc<CompiledSniRoute>> {
        let index = self.sni_domains.find(normalize_domain(sni), |&index| Some(index))?;
        Some(self.sni[index].clone())
    }
}

fn normalize_domain(domain: &str) -> &str {
    domain.trim().trim_end_matches('.')
}

/// Canonical configuration keys shared by routing, conflict checks and DNS.
/// Wildcards store only the suffix. Request lookups still borrow the original host.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GatewayDomainPattern<'a> {
    Wildcard(Cow<'a, str>),
    Exact(Cow<'a, str>),
}

fn domain_pattern_parts(domain: &str) -> (bool, &str) {
    let domain = domain.trim();
    // Classify before removing trailing dots, otherwise "*." becomes an exact "*".
    let suffix = domain.strip_prefix("*.");
    (suffix.is_some(), suffix.unwrap_or(domain).trim_end_matches('.'))
}

impl<'a> GatewayDomainPattern<'a> {
    pub fn parse(domain: &'a str) -> Option<Self> {
        let (wildcard, key) = domain_pattern_parts(domain);
        if key.is_empty() {
            return None;
        }
        let key = if key.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(key.to_ascii_lowercase())
        } else {
            Cow::Borrowed(key)
        };
        Some(if wildcard { Self::Wildcard(key) } else { Self::Exact(key) })
    }
}

/// Older versions accepted "*." as a nonempty domain. Preserve that storage
/// contract on load, but only parsed patterns may participate in matching.
pub fn validate_persisted_domains(
    rule: &HttpUpstreamRuleConfig,
) -> Result<(), GatewayRuleConfigError> {
    if (rule.domains.is_empty()
        && matches!(rule.match_rule, HttpUpstreamMatchRule::LegacyPathPrefix { .. }))
        || rule.domains.iter().any(|domain| {
            let (wildcard, key) = domain_pattern_parts(domain);
            wildcard || !key.is_empty()
        })
    {
        Ok(())
    } else {
        Err(GatewayRuleConfigError::DomainsRequired { rule_name: rule.name.clone() })
    }
}

fn normalize_prefix(prefix: &str) -> Result<String, GatewayRuleConfigError> {
    let trimmed = prefix.trim();
    if !trimmed.starts_with('/') {
        return Err(GatewayRuleConfigError::InvalidPathPrefix { prefix: prefix.to_string() });
    }
    let normalized = trimmed.trim_end_matches('/');
    Ok(if normalized.is_empty() { "/".to_string() } else { normalized.to_string() })
}

/// `prefix` has already been normalized during compilation.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::GatewayDomainPattern::{self, Exact, Wildcard};

    #[test]
    fn domain_patterns_require_a_nonempty_key_after_normalization() {
        for ignored in ["", "  ", " . ", "*.", " *... "] {
            assert_eq!(GatewayDomainPattern::parse(ignored), None, "{ignored:?}");
        }
        assert_eq!(
            GatewayDomainPattern::parse("  API.Example.Com.  "),
            Some(Exact("api.example.com".into()))
        );
        assert_eq!(
            GatewayDomainPattern::parse(" *.Svc.Example.COM. "),
            Some(Wildcard("svc.example.com".into()))
        );
    }
}
