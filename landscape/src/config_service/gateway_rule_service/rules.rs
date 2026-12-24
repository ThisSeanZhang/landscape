use http::{HeaderName, HeaderValue};
use landscape_common::domain::dns::redirect::{
    self, DnsRedirectAnswerMode, DynamicDnsMatch, DynamicDnsRedirectBatch,
    DynamicDnsRedirectRecord, DynamicDnsRedirectScope,
};
use landscape_common::domain::gateway::routes::{self, GatewayDomainPattern};
use landscape_common::domain::gateway::{
    ClientIpHeaderPolicy, GatewayRuleConfigError, HttpPathGroup, HttpUpstreamConfig,
    HttpUpstreamMatchRule, HttpUpstreamRuleConfig,
};
use std::collections::HashSet;

const GATEWAY_DYNAMIC_DNS_REDIRECT_SOURCE_ID: &str = "gateway-auto-local-ips";

/// Older SNI rules omitted this HTTP-only field, or persisted its default after
/// being exported. Passthrough never used it; normalize only loaded/imported data
/// so newly submitted rules still receive strict validation.
pub(super) fn normalize_persisted_gateway_rules(rules: &mut [HttpUpstreamRuleConfig]) {
    for rule in rules {
        if matches!(rule.match_rule, HttpUpstreamMatchRule::SniProxy) {
            rule.upstream.client_ip_headers = ClientIpHeaderPolicy::None;
        }
    }
}

pub(super) fn validate_gateway_rule(
    config: &HttpUpstreamRuleConfig,
    existing_rules: &[HttpUpstreamRuleConfig],
) -> Result<(), GatewayRuleConfigError> {
    if matches!(config.match_rule, HttpUpstreamMatchRule::LegacyPathPrefix { .. }) {
        return Err(GatewayRuleConfigError::LegacyPathPrefixUnsupported);
    }
    if !config.domains.iter().any(|domain| GatewayDomainPattern::parse(domain).is_some()) {
        return Err(GatewayRuleConfigError::DomainsRequired { rule_name: config.name.clone() });
    }
    validate_rule(config, existing_rules)
}

/// Existing legacy rules remain loadable, but every candidate must be valid
/// before it can replace the live routes and their DNS batch.
pub(super) fn validate_persisted_gateway_rules(
    rules: &[HttpUpstreamRuleConfig],
) -> Result<(), (usize, GatewayRuleConfigError)> {
    for (index, rule) in rules.iter().enumerate() {
        routes::validate_persisted_domains(rule)
            .and_then(|()| validate_rule(rule, rules))
            .map_err(|e| (index, e))?;
    }
    Ok(())
}

fn validate_rule(
    config: &HttpUpstreamRuleConfig,
    rules: &[HttpUpstreamRuleConfig],
) -> Result<(), GatewayRuleConfigError> {
    match &config.match_rule {
        HttpUpstreamMatchRule::Host { path_groups } => {
            validate_http_upstream(&config.upstream)?;
            validate_path_groups(&config.name, path_groups)?;
        }
        HttpUpstreamMatchRule::SniProxy => {
            validate_sni_upstream(&config.upstream)?;
        }
        HttpUpstreamMatchRule::LegacyPathPrefix { prefix } => {
            normalize_prefix(prefix)?;
            return validate_http_upstream(&config.upstream);
        }
    }
    check_domain_conflicts(config, rules)
}

fn validate_http_upstream(upstream: &HttpUpstreamConfig) -> Result<(), GatewayRuleConfigError> {
    validate_header_block(upstream)
}

fn validate_sni_upstream(upstream: &HttpUpstreamConfig) -> Result<(), GatewayRuleConfigError> {
    if !upstream.request_headers.is_empty()
        || !matches!(upstream.client_ip_headers, ClientIpHeaderPolicy::None)
    {
        return Err(GatewayRuleConfigError::SniProxyHeaderUnsupported);
    }

    validate_header_block(upstream)
}

fn validate_header_block(upstream: &HttpUpstreamConfig) -> Result<(), GatewayRuleConfigError> {
    for header in &upstream.request_headers {
        HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|_| GatewayRuleConfigError::InvalidHeaderName { name: header.name.clone() })?;
        HeaderValue::from_str(&header.value).map_err(|_| {
            GatewayRuleConfigError::InvalidHeaderValue { name: header.name.clone() }
        })?;
    }

    Ok(())
}

fn validate_path_groups(
    rule_name: &str,
    path_groups: &[HttpPathGroup],
) -> Result<(), GatewayRuleConfigError> {
    let mut seen = HashSet::new();

    for group in path_groups {
        let normalized = normalize_prefix(&group.prefix)?;
        if !seen.insert(normalized.clone()) {
            return Err(GatewayRuleConfigError::DuplicatePathGroupPrefix {
                prefix: group.prefix.clone(),
                rule_name: rule_name.to_string(),
            });
        }
        validate_http_upstream(&group.upstream)?;
    }

    Ok(())
}

fn check_domain_conflicts(
    config: &HttpUpstreamRuleConfig,
    existing_rules: &[HttpUpstreamRuleConfig],
) -> Result<(), GatewayRuleConfigError> {
    use GatewayDomainPattern::{Exact, Wildcard};

    for existing in existing_rules {
        if existing.id == config.id
            || matches!(existing.match_rule, HttpUpstreamMatchRule::LegacyPathPrefix { .. })
        {
            continue;
        }

        for new_domain in &config.domains {
            let Some(new) = GatewayDomainPattern::parse(new_domain) else {
                continue;
            };
            for existing_domain in &existing.domains {
                let Some(other) = GatewayDomainPattern::parse(existing_domain) else {
                    continue;
                };
                let error = match (&new, &other) {
                    _ if new == other => GatewayRuleConfigError::HostConflict {
                        domain: new_domain.clone(),
                        rule_name: existing.name.clone(),
                    },
                    (Wildcard(suffix), Exact(host)) if is_subdomain(host, suffix) => {
                        GatewayRuleConfigError::WildcardCoversDomain {
                            wildcard: new_domain.clone(),
                            domain: existing_domain.clone(),
                            rule_name: existing.name.clone(),
                        }
                    }
                    (Exact(host), Wildcard(suffix)) if is_subdomain(host, suffix) => {
                        GatewayRuleConfigError::WildcardCoversDomain {
                            wildcard: existing_domain.clone(),
                            domain: new_domain.clone(),
                            rule_name: existing.name.clone(),
                        }
                    }
                    (Wildcard(left), Wildcard(right))
                        if is_subdomain(left, right) || is_subdomain(right, left) =>
                    {
                        GatewayRuleConfigError::DomainPatternOverlap {
                            domain: new_domain.clone(),
                            other_domain: existing_domain.clone(),
                            rule_name: existing.name.clone(),
                        }
                    }
                    _ => continue,
                };
                return Err(error);
            }
        }
    }
    Ok(())
}

fn is_subdomain(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix).is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
}

fn normalize_prefix(prefix: &str) -> Result<String, GatewayRuleConfigError> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(GatewayRuleConfigError::InvalidPathPrefix { prefix: prefix.to_string() });
    }

    let normalized = trimmed.trim_end_matches('/');
    Ok(if normalized.is_empty() { "/" } else { normalized }.to_owned())
}

pub(super) fn build_gateway_dynamic_dns_redirect_batch(
    rules: &[HttpUpstreamRuleConfig],
) -> DynamicDnsRedirectBatch {
    let mut domains = rules
        .iter()
        .filter(|rule| rule.enable)
        .flat_map(|rule| rule.domains.iter())
        .filter_map(|domain| GatewayDomainPattern::parse(domain))
        .collect::<Vec<_>>();
    domains.sort();
    domains.dedup();

    DynamicDnsRedirectBatch {
        source_id: GATEWAY_DYNAMIC_DNS_REDIRECT_SOURCE_ID.to_string(),
        scope: DynamicDnsRedirectScope::Global,
        records: domains
            .into_iter()
            .map(|domain| DynamicDnsRedirectRecord {
                match_rule: match domain {
                    GatewayDomainPattern::Wildcard(suffix) => {
                        DynamicDnsMatch::Domain(suffix.into_owned())
                    }
                    GatewayDomainPattern::Exact(host) => DynamicDnsMatch::Full(host.into_owned()),
                },
                answer_mode: DnsRedirectAnswerMode::AllLocalIps,
                result_info: vec![],
                ttl_secs: redirect::DEFAULT_STATIC_DNS_REDIRECT_TTL_SECS,
                block_metadata_queries: redirect::DEFAULT_BLOCK_METADATA_QUERIES,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use landscape_common::domain::dns::redirect::{DnsRedirectAnswerMode, DynamicDnsRedirectScope};
    use landscape_common::domain::gateway::{
        ClientIpHeaderPolicy, HttpUpstreamConfig, HttpUpstreamTarget, LoadBalanceMethod,
        ProxyHeaderConflictMode, ProxyRequestHeader,
    };

    fn upstream_target() -> HttpUpstreamTarget {
        HttpUpstreamTarget {
            address: "127.0.0.1".to_string(),
            port: 8080,
            weight: 1,
            tls: false,
            skip_cert_verify: false,
        }
    }

    fn upstream() -> HttpUpstreamConfig {
        HttpUpstreamConfig {
            targets: vec![upstream_target()],
            load_balance: LoadBalanceMethod::RoundRobin,
            health_check: None,
            request_headers: vec![],
            header_conflict_mode: ProxyHeaderConflictMode::Set,
            client_ip_headers: ClientIpHeaderPolicy::Standard,
        }
    }

    fn rule(
        name: &str,
        domains: &[&str],
        match_rule: HttpUpstreamMatchRule,
    ) -> HttpUpstreamRuleConfig {
        HttpUpstreamRuleConfig {
            id: uuid::Uuid::new_v4(),
            enable: true,
            name: name.to_string(),
            domains: domains.iter().map(|domain| domain.to_string()).collect(),
            match_rule,
            upstream: upstream(),
            update_at: 0.0,
        }
    }

    #[test]
    fn domain_conflicts_detect_cross_type_exact_match() {
        let existing = rule(
            "host-rule",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let new_rule = rule("sni-rule", &["api.example.com"], HttpUpstreamMatchRule::SniProxy);

        let err = check_domain_conflicts(&new_rule, &[existing]).unwrap_err();

        assert!(matches!(err, GatewayRuleConfigError::HostConflict { .. }));
    }

    #[test]
    fn domain_conflicts_detect_existing_wildcard_covering_specific_domain() {
        let existing = rule(
            "wildcard-host",
            &["*.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let new_rule = rule("sni-specific", &["api.example.com"], HttpUpstreamMatchRule::SniProxy);

        let err = check_domain_conflicts(&new_rule, &[existing]).unwrap_err();

        assert!(matches!(err, GatewayRuleConfigError::WildcardCoversDomain { .. }));
    }

    #[test]
    fn domain_conflicts_allow_distinct_domains() {
        let existing = rule(
            "host-rule",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let new_rule = rule("sni-rule", &["static.example.com"], HttpUpstreamMatchRule::SniProxy);

        let result = check_domain_conflicts(&new_rule, &[existing]);
        assert!(result.is_ok());
    }

    #[test]
    fn domain_conflicts_detect_overlapping_wildcards() {
        let existing = rule(
            "wildcard-host",
            &["*.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let new_rule =
            rule("nested-wildcard", &["*.api.example.com"], HttpUpstreamMatchRule::SniProxy);

        let err = check_domain_conflicts(&new_rule, &[existing]).unwrap_err();

        assert!(matches!(err, GatewayRuleConfigError::DomainPatternOverlap { .. }));
    }

    #[test]
    fn validate_path_groups_rejects_duplicate_normalized_prefixes() {
        let path_groups = vec![
            HttpPathGroup {
                prefix: "/api".to_string(),
                rewrite_mode: Default::default(),
                upstream: upstream(),
            },
            HttpPathGroup {
                prefix: "/api/".to_string(),
                rewrite_mode: Default::default(),
                upstream: upstream(),
            },
        ];

        let err = validate_path_groups("api-host", &path_groups).unwrap_err();
        assert!(matches!(err, GatewayRuleConfigError::DuplicatePathGroupPrefix { .. }));
    }

    #[test]
    fn validate_path_groups_allows_nested_prefixes() {
        let path_groups = vec![
            HttpPathGroup {
                prefix: "/api".to_string(),
                rewrite_mode: Default::default(),
                upstream: upstream(),
            },
            HttpPathGroup {
                prefix: "/api/v1".to_string(),
                rewrite_mode: Default::default(),
                upstream: upstream(),
            },
        ];

        assert!(validate_path_groups("api-host", &path_groups).is_ok());
    }

    #[test]
    fn validate_gateway_rule_rejects_missing_domains() {
        let rule =
            rule("host-without-domain", &[], HttpUpstreamMatchRule::Host { path_groups: vec![] });

        let err = validate_gateway_rule(&rule, &[]).unwrap_err();
        assert!(matches!(err, GatewayRuleConfigError::DomainsRequired { .. }));
    }

    #[test]
    fn validate_gateway_rule_rejects_sni_proxy_headers() {
        let mut rule =
            rule("sni-with-headers", &["api.example.com"], HttpUpstreamMatchRule::SniProxy);
        rule.upstream.request_headers =
            vec![ProxyRequestHeader { name: "X-Test".to_string(), value: "1".to_string() }];

        let err = validate_gateway_rule(&rule, &[]).unwrap_err();
        assert!(matches!(err, GatewayRuleConfigError::SniProxyHeaderUnsupported));
    }

    #[test]
    fn validate_gateway_rule_rejects_invalid_header_name() {
        let mut rule = rule(
            "host-with-invalid-header",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        rule.upstream.request_headers = vec![ProxyRequestHeader {
            name: "bad header".to_string(),
            value: "1".to_string(),
        }];
        rule.upstream.client_ip_headers = ClientIpHeaderPolicy::None;

        let err = validate_gateway_rule(&rule, &[]).unwrap_err();
        assert!(matches!(err, GatewayRuleConfigError::InvalidHeaderName { .. }));
    }

    #[test]
    fn validate_gateway_rule_rejects_legacy_path_prefix_updates() {
        let rule = rule(
            "legacy-path",
            &["api.example.com"],
            HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/api".to_string() },
        );

        let err = validate_gateway_rule(&rule, &[]).unwrap_err();
        assert!(matches!(err, GatewayRuleConfigError::LegacyPathPrefixUnsupported));
    }

    #[test]
    fn normalize_prefix_trims_trailing_slash() {
        assert_eq!(normalize_prefix("/api").unwrap(), "/api");
        assert_eq!(normalize_prefix("/api/").unwrap(), "/api");
        assert_eq!(normalize_prefix("/").unwrap(), "/");
    }

    #[test]
    fn normalize_prefix_rejects_missing_leading_slash() {
        let err = normalize_prefix("api").unwrap_err();
        assert!(matches!(err, GatewayRuleConfigError::InvalidPathPrefix { .. }));
    }

    #[test]
    fn build_gateway_dynamic_dns_redirect_batch_uses_all_local_ips() {
        let rules = vec![
            rule(
                "gateway-host",
                &["Example.com.", "*.svc.example.com", " example.com "],
                HttpUpstreamMatchRule::Host { path_groups: vec![] },
            ),
            rule("disabled", &["ignored.example.com"], HttpUpstreamMatchRule::SniProxy),
        ];
        let mut rules = rules;
        rules[1].enable = false;

        let batch = build_gateway_dynamic_dns_redirect_batch(&rules);

        assert_eq!(batch.source_id, GATEWAY_DYNAMIC_DNS_REDIRECT_SOURCE_ID);
        assert_eq!(batch.scope, DynamicDnsRedirectScope::Global);
        assert_eq!(batch.records.len(), 2);
        assert!(batch.records.iter().all(|record| {
            record.answer_mode == DnsRedirectAnswerMode::AllLocalIps
                && record.result_info.is_empty()
                && record.ttl_secs == redirect::DEFAULT_STATIC_DNS_REDIRECT_TTL_SECS
        }));
        assert!(batch
            .records
            .iter()
            .any(|record| record.match_rule == DynamicDnsMatch::Full("example.com".to_string())));
        assert!(batch.records.iter().any(|record| {
            record.match_rule == DynamicDnsMatch::Domain("svc.example.com".to_string())
        }));
    }

    #[test]
    fn missing_wildcard_suffix_is_ignored_for_conflicts_and_dynamic_dns() {
        let host = HttpUpstreamMatchRule::Host { path_groups: vec![] };
        let mixed = rule("mixed", &["example.com", "*."], host.clone());
        let persisted = rule("old", &["*."], host.clone());
        let other = rule("other", &["other.example.com", " *... "], host.clone());
        let duplicate = rule("duplicate", &[" EXAMPLE.COM. "], host);
        let rules = [mixed, persisted];

        validate_persisted_gateway_rules(&rules).unwrap();
        validate_gateway_rule(&other, &rules).unwrap();
        assert!(matches!(
            validate_gateway_rule(&duplicate, &rules),
            Err(GatewayRuleConfigError::HostConflict { .. })
        ));
        assert!(matches!(
            validate_gateway_rule(&rules[1], &[]),
            Err(GatewayRuleConfigError::DomainsRequired { .. })
        ));
        let batch = build_gateway_dynamic_dns_redirect_batch(&rules);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].match_rule, DynamicDnsMatch::Full("example.com".into()));
        assert!(build_gateway_dynamic_dns_redirect_batch(&rules[1..]).records.is_empty());
    }

    #[test]
    fn domain_conflicts_use_the_same_normalization_as_routes_and_dns() {
        let existing = rule(
            "host-rule",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let normalized_duplicate = rule(
            "duplicate",
            &["  API.Example.COM.  "],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        assert!(matches!(
            validate_gateway_rule(&normalized_duplicate, std::slice::from_ref(&existing)),
            Err(GatewayRuleConfigError::HostConflict { .. })
        ));
        assert!(matches!(
            validate_persisted_gateway_rules(&[existing, normalized_duplicate]),
            Err((0, GatewayRuleConfigError::HostConflict { .. }))
        ));
    }

    #[test]
    fn domain_conflicts_normalize_wildcards_before_checking_coverage() {
        let wildcard = rule(
            "wildcard",
            &["  *.Example.COM.  "],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let specific = rule(
            "specific",
            &[" API.EXAMPLE.COM. "],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        assert!(matches!(
            validate_gateway_rule(&specific, std::slice::from_ref(&wildcard)),
            Err(GatewayRuleConfigError::WildcardCoversDomain { .. })
        ));
        assert!(matches!(
            validate_gateway_rule(&wildcard, &[specific]),
            Err(GatewayRuleConfigError::WildcardCoversDomain { .. })
        ));
        let nested = rule(
            "nested",
            &[" *.API.EXAMPLE.COM. "],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        assert!(matches!(
            validate_gateway_rule(&nested, &[wildcard]),
            Err(GatewayRuleConfigError::DomainPatternOverlap { .. })
        ));
    }

    #[test]
    fn persisted_legacy_rules_remain_readable_but_cannot_be_saved() {
        let legacy = rule(
            "legacy-fallback",
            &[],
            HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/api/".into() },
        );
        assert!(validate_persisted_gateway_rules(std::slice::from_ref(&legacy)).is_ok());
        assert!(matches!(
            validate_gateway_rule(&legacy, &[]),
            Err(GatewayRuleConfigError::LegacyPathPrefixUnsupported)
        ));
    }

    #[test]
    fn persisted_candidates_reject_invalid_rules_including_legacy_headers() {
        let valid = rule(
            "valid",
            &["valid.example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
        );
        let invalid_host =
            rule("empty-domain", &[" . "], HttpUpstreamMatchRule::Host { path_groups: vec![] });
        assert!(matches!(
            validate_persisted_gateway_rules(&[valid.clone(), invalid_host]),
            Err((1, GatewayRuleConfigError::DomainsRequired { .. }))
        ));
        let mut invalid_legacy = rule(
            "invalid-legacy",
            &[],
            HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/legacy".into() },
        );
        invalid_legacy.upstream.request_headers = vec![ProxyRequestHeader {
            name: "x-injected".into(),
            value: "value\r\nx-extra: injected".into(),
        }];
        assert!(matches!(
            validate_persisted_gateway_rules(&[valid, invalid_legacy]),
            Err((1, GatewayRuleConfigError::InvalidHeaderValue { .. }))
        ));
    }
}
