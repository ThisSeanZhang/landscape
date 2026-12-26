use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use landscape_common::domain::dns::{
    FlowDnsDependencies,
    config::DnsUpstreamConfig,
    redirect::{DEFAULT_STATIC_DNS_REDIRECT_TTL_SECS, DNSRedirectRule, DynamicDnsRedirectBatch},
    rule::{DNSRuleConfig, DomainConfig, RuleSource},
};
use landscape_common::domain::flow::QOS_UNSET;
use landscape_common::event::hub::AppliedRoutes;
use landscape_core::geo_cache::SiteMatcherRegistry;
use uuid::Uuid;

use crate::resolve::{
    engine::ResolveEngine,
    matcher::RuntimeRuleMatcher,
    redirect::RedirectEngine,
    rule::{DNSRedirectRuntime, DNSResolveRuntime, RedirectRuleParams, ResolveRuleParams},
};
use crate::upstream::pool::ResolvePool;

#[derive(Clone)]
pub struct EngineBuilder {
    registry: Arc<SiteMatcherRegistry>,
    resolvers: Arc<ResolvePool>,
}

impl EngineBuilder {
    pub fn new(registry: Arc<SiteMatcherRegistry>) -> Self {
        Self {
            registry,
            resolvers: Arc::new(ResolvePool::default()),
        }
    }

    pub async fn build_flow(
        &self,
        flow_id: u32,
        dns_rules: Vec<DNSRuleConfig>,
        redirects: Vec<DNSRedirectRule>,
        dynamic_redirects: Vec<DynamicDnsRedirectBatch>,
        upstreams: Vec<DnsUpstreamConfig>,
    ) -> (RedirectEngine, ResolveEngine, FlowDnsDependencies) {
        let upstreams = upstreams
            .into_iter()
            .map(|upstream| (upstream.id, upstream))
            .collect::<HashMap<_, _>>();
        let mut dependencies = FlowDnsDependencies::default();
        let mut redirect_runtimes = Vec::new();

        for redirect in redirects {
            if !redirect.enable || redirect.match_rules.is_empty() {
                continue;
            }
            let Some(matcher) =
                self.build_rule_matcher(redirect.match_rules, false, &mut dependencies).await
            else {
                continue;
            };
            redirect_runtimes.push(DNSRedirectRuntime::new(RedirectRuleParams {
                redirect_id: Some(redirect.id),
                dynamic_redirect_source: None,
                answer_mode: redirect.answer_mode,
                matcher,
                result_info: redirect.result_info,
                ttl_secs: DEFAULT_STATIC_DNS_REDIRECT_TTL_SECS,
                block_metadata_queries: redirect.block_metadata_queries,
            }));
        }

        for batch in dynamic_redirects {
            dependencies.dynamic_redirect_sources.insert(batch.source_id.clone());
            for record in batch.records {
                let matcher =
                    RuntimeRuleMatcher::new(vec![record.match_rule.into()], vec![], vec![], false);
                if matcher.is_empty() {
                    continue;
                }
                redirect_runtimes.push(DNSRedirectRuntime::new(RedirectRuleParams {
                    redirect_id: None,
                    dynamic_redirect_source: Some(batch.source_id.clone()),
                    answer_mode: record.answer_mode,
                    matcher,
                    result_info: record.result_info,
                    ttl_secs: record.ttl_secs,
                    block_metadata_queries: record.block_metadata_queries,
                }));
            }
        }

        let mut resolve_runtimes = Vec::with_capacity(dns_rules.len());
        for rule in dns_rules {
            if !rule.enable {
                continue;
            }
            dependencies.upstream_ids.insert(rule.upstream_id);
            let Some(upstream) = upstreams.get(&rule.upstream_id) else {
                tracing::warn!(rule_id = %rule.id, upstream_id = %rule.upstream_id, "skip DNS rule with missing upstream");
                continue;
            };
            let Some(matcher) = self.build_rule_matcher(rule.source, true, &mut dependencies).await
            else {
                continue;
            };
            let Some(resolve_runtime) = DNSResolveRuntime::new(ResolveRuleParams {
                rule_id: rule.id,
                order: rule.index,
                filter: rule.filter,
                mark: rule.mark,
                qos: rule.qos.map_or(QOS_UNSET, |q| q.minor()),
                upstream: upstream.clone(),
                matcher,
                flow_id,
                pool: self.resolvers.clone(),
            }) else {
                continue;
            };
            resolve_runtimes.push((rule.index, resolve_runtime));
        }

        (RedirectEngine::new(redirect_runtimes), ResolveEngine::new(resolve_runtimes), dependencies)
    }

    pub(crate) fn apply_routes(&self, routes: AppliedRoutes) -> usize {
        self.resolvers.apply_routes(routes)
    }

    /// Invalidates lookup keys for the given upstream ids so the next
    /// flow refresh rebuilds them unconditionally. Called on
    /// `UpstreamsChanged` before the dependent flows are refreshed.
    pub fn invalidate_upstreams(&self, upstream_ids: &HashSet<Uuid>) {
        self.resolvers.invalidate(upstream_ids);
    }

    async fn build_rule_matcher(
        &self,
        sources: Vec<RuleSource>,
        match_all_if_empty: bool,
        dependencies: &mut FlowDnsDependencies,
    ) -> Option<RuntimeRuleMatcher> {
        let match_all = match_all_if_empty && sources.is_empty();
        dependencies.geo_keys.extend(sources.iter().filter_map(|source| match source {
            RuleSource::GeoKey(config) => Some(config.get_file_cache_key()),
            RuleSource::Config(_) => None,
        }));
        let mut manual = Vec::<DomainConfig>::new();
        let mut positive_geo = Vec::new();
        let mut negative_geo = Vec::new();

        for source in sources {
            match source {
                RuleSource::Config(config) => manual.push(config),
                RuleSource::GeoKey(config) => {
                    let inverse = config.inverse;
                    // Confirmed behavior: a missing, unreadable, or empty GeoKey only
                    // drops that single source — the other sources (manual domains or
                    // valid geo keys) are kept. An inverse (negative) key with no
                    // effective domains is skipped like a positive one; it is NOT
                    // treated as an empty exclusion set, which would turn the rule
                    // into a match-all and shadow all later rules.
                    let Some(matcher) = self.registry.get_or_build(&config).await else {
                        continue;
                    };
                    if inverse {
                        negative_geo.push(matcher);
                    } else {
                        positive_geo.push((config, matcher));
                    }
                }
            }
        }

        // Manual rules can also become empty during compilation. Only an
        // intentionally empty source list can opt into match_all.
        let matcher =
            RuntimeRuleMatcher::from_sources(manual, positive_geo, negative_geo, match_all);
        (!matcher.is_empty()).then_some(matcher)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Arc};

    use landscape_common::{
        domain::dns::{
            config::DnsUpstreamConfig,
            redirect::{DNSRedirectRule, DnsRedirectAnswerMode},
            rule::{DNSRuleConfig, DomainConfig, DomainMatchType, RuleSource},
        },
        domain::flow::mark::{FlowMark, SocketMark},
        domain::geo::{GeoConfigKey, GeoSiteFileConfig},
    };
    use landscape_core::geo_cache::{
        GeoCacheDatabase, SiteCacheRepository, SiteMatcherRegistry, SiteRuleRow,
    };
    use std::net::IpAddr;

    use super::EngineBuilder;
    use crate::domain::ParsedDomain;
    use crate::resolve::engine::ResolveEngine;
    use hickory_proto::rr::RecordType;

    fn pd(name: &str) -> ParsedDomain {
        ParsedDomain::new(name).unwrap()
    }

    fn geo_key(attribute_key: Option<&str>) -> GeoConfigKey {
        GeoConfigKey {
            name: "geosite".to_string(),
            key: "TEST".to_string(),
            inverse: false,
            attribute_key: attribute_key.map(str::to_string),
        }
    }

    fn missing_key(name: &str, inverse: bool) -> GeoConfigKey {
        GeoConfigKey {
            name: "geosite".to_string(),
            key: name.to_string(),
            inverse,
            attribute_key: None,
        }
    }

    fn domain(value: &str, attributes: &[&str]) -> GeoSiteFileConfig {
        GeoSiteFileConfig {
            match_type: DomainMatchType::Full,
            value: value.to_string(),
            attributes: attributes.iter().map(|value| (*value).to_string()).collect(),
        }
    }

    async fn write_geo_entry(
        repo: &SiteCacheRepository,
        geo_key: &str,
        content_hash: &str,
        values: Vec<GeoSiteFileConfig>,
    ) {
        let rules = values
            .into_iter()
            .map(|value| SiteRuleRow::new(value.match_type, value.value, value.attributes))
            .collect();
        repo.replace_by_name("geosite", geo_key, content_hash, rules).await.unwrap();
    }

    /// Builder whose registry holds one material key `TEST` (`all.example`
    /// untagged, `tagged.example` tagged "tagged").
    async fn builder() -> (EngineBuilder, SiteCacheRepository) {
        let repo = SiteCacheRepository::new(GeoCacheDatabase::site_mem().await);
        write_geo_entry(
            &repo,
            "TEST",
            "hash-1",
            vec![domain("all.example", &[]), domain("tagged.example", &["tagged"])],
        )
        .await;
        (EngineBuilder::new(Arc::new(SiteMatcherRegistry::new(repo.clone()))), repo)
    }

    async fn empty_builder() -> EngineBuilder {
        let repo = SiteCacheRepository::new(GeoCacheDatabase::site_mem().await);
        EngineBuilder::new(Arc::new(SiteMatcherRegistry::new(repo)))
    }

    fn manual(value: &str) -> RuleSource {
        RuleSource::Config(DomainConfig {
            match_type: DomainMatchType::Full,
            value: value.to_string(),
        })
    }

    fn dns_rule(index: u32, source: Vec<RuleSource>, upstream_id: uuid::Uuid) -> DNSRuleConfig {
        DNSRuleConfig {
            id: uuid::Uuid::new_v4(),
            name: "test".to_string(),
            index,
            enable: true,
            filter: Default::default(),
            upstream_id,
            mark: Default::default(),
            qos: None,
            source,
            flow_id: 7,
            update_at: 0.0,
        }
    }

    fn redirect(match_rules: Vec<RuleSource>) -> DNSRedirectRule {
        DNSRedirectRule {
            id: uuid::Uuid::new_v4(),
            name: None,
            remark: "test".to_string(),
            enable: true,
            match_rules,
            answer_mode: DnsRedirectAnswerMode::StaticIps,
            result_info: vec![IpAddr::from([192, 0, 2, 1])],
            apply_flows: vec![],
            block_metadata_queries: true,
            update_at: 0.0,
        }
    }

    async fn adguard_builder(input: &str) -> (EngineBuilder, SiteCacheRepository) {
        use landscape_protobuf::adguard::stream_adguard_keys;
        use std::{collections::HashMap, io::Cursor};

        let (builder, repo) = builder().await;
        let mut groups = HashMap::<_, Vec<_>>::new();
        let failed = stream_adguard_keys(
            Cursor::new(input),
            || false,
            |kind, rule| {
                groups.entry(format!("MY-LIST{}", kind.suffix())).or_default().push(rule);
                Ok(())
            },
        )
        .unwrap();
        assert!(failed.is_empty());
        for (key, rules) in groups {
            write_geo_entry(&repo, &key, "imported", rules).await;
        }
        (builder, repo)
    }

    fn selected(suffix: &str) -> RuleSource {
        RuleSource::GeoKey(missing_key(&format!("MY-LIST{suffix}"), false))
    }

    #[tokio::test]
    async fn adguard_split_selection_is_scoped_to_the_rule_and_source() {
        let (builder, repo) = adguard_builder(
            "||example.com^\n0.0.0.0 hosts.test\n|single.test^\n||ad*.site.test^\n\
             @@||safe.example.com^\n@@||static-v*.example.com^\n@@|ad1.site.test^\n\
             /^log[0-9]\\.test$/\n@@/^ok\\.example\\.com$/\n",
        )
        .await;
        let base = vec![selected("")];
        let all = vec![selected("-REGEX"), selected(""), selected("-EXACT"), selected("-WILDCARD")];
        let upstream = DnsUpstreamConfig::default();
        let (redirects, resolver, deps) = builder
            .build_flow(
                7,
                vec![dns_rule(10, base, upstream.id)],
                vec![redirect(all)],
                vec![],
                vec![upstream],
            )
            .await;
        assert_eq!(deps.geo_keys.len(), 4);
        for (domain, old, combined) in [
            ("example.com", true, true),
            ("safe.example.com", false, false),
            ("static-v1.example.com", true, false),
            ("ok.example.com", true, false),
            ("hosts.test", true, true),
            ("sub.hosts.test", false, false),
            ("single.test", false, true),
            ("sub.single.test", false, false),
            ("ad1.site.test", false, false),
            ("ad2.site.test", false, true),
            ("log9.test", false, true),
        ] {
            assert_eq!(resolver.find_match(&pd(domain)).is_some(), old, "{domain}");
            assert_eq!(
                redirects.lookup(&pd(domain), RecordType::A, None).is_some(),
                combined,
                "{domain}"
            );
        }

        let name = "static-v1.example.com";
        let allowed = pd(name);
        let key = missing_key("MY-LIST-WILDCARD", false);
        assert!(repo.list_attributes(&key.get_file_cache_key()).await.unwrap().is_empty());
        repo.replace_by_name(
            "other",
            "MY-LIST",
            "other",
            vec![SiteRuleRow::new(DomainMatchType::Full, name.into(), HashSet::new())],
        )
        .await
        .unwrap();
        let other = RuleSource::GeoKey(GeoConfigKey {
            name: "other".into(),
            ..missing_key("MY-LIST", false)
        });
        for extra in [manual(name), selected("-ALLOW"), other] {
            let sources = vec![selected(""), selected("-WILDCARD"), extra];
            let matcher =
                builder.build_rule_matcher(sources, false, &mut Default::default()).await.unwrap();
            assert!(matcher.is_match(&allowed));
        }
    }

    #[tokio::test]
    async fn adguard_exception_only_companion_is_never_an_inverse_match_all() {
        let (builder, _) = adguard_builder("||trbo.com^\n@@||static-v*.trbo.com^\n").await;
        let resolver = builder
            .build_rule_matcher(
                vec![selected(""), selected("-WILDCARD")],
                false,
                &mut Default::default(),
            )
            .await
            .unwrap();
        assert!(resolver.is_match(&pd("ads.trbo.com")));
        assert!(!resolver.is_match(&pd("static-v1.trbo.com")));
        for inverse in [false, true] {
            let source = RuleSource::GeoKey(missing_key("MY-LIST-WILDCARD", inverse));
            assert!(
                builder
                    .build_rule_matcher(vec![source], true, &mut Default::default())
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn adguard_unmatchable_or_cancelled_wildcards_do_not_enable_inverse_rules() {
        let label = "a".repeat(64);
        let (builder, _) =
            adguard_builder(&format!("||base.test^\n||{label}*.test^\n@@||{label}*.test.net^\n"))
                .await;
        for key in ["MY-LIST-WILDCARD", "MY-LIST-ALLOW"] {
            let inverse = RuleSource::GeoKey(missing_key(key, true));
            assert!(
                builder
                    .build_rule_matcher(vec![inverse], true, &mut Default::default())
                    .await
                    .is_none()
            );
        }

        let inverse = || RuleSource::GeoKey(missing_key("MY-LIST-WILDCARD", true));
        let partial = "||base.test^\n||ad*.test^\n@@|ad*.test^";
        let (builder, _) = adguard_builder(partial).await;
        let matcher = builder
            .build_rule_matcher(vec![inverse()], true, &mut Default::default())
            .await
            .unwrap();
        assert!(!matcher.is_match(&pd("x.ads.test")));
        assert!(matcher.is_match(&pd("ads.test")));

        let (builder, _) = adguard_builder(&format!("{partial}\n@@|*.ad*.test^")).await;
        assert!(
            builder
                .build_rule_matcher(vec![inverse()], true, &mut Default::default())
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn adguard_unmatchable_regexes_cannot_be_inverted_into_match_all() {
        let (builder, _) =
            adguard_builder("||base.test^\n/^foo:80\\.test$/\n@@/^bar:443\\.test$/").await;
        for key in ["MY-LIST-REGEX", "MY-LIST-ALLOW"] {
            let inverse = RuleSource::GeoKey(missing_key(key, true));
            assert!(
                builder
                    .build_rule_matcher(vec![inverse], true, &mut Default::default())
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn adguard_cancelled_regex_cannot_capture_unrelated_queries_when_inverted() {
        let (builder, _) = adguard_builder(
            "||example.com^\n/^Ads[0-9]+\\.example\\.com$/\n@@/^ads.*\\.example\\.com$/\n",
        )
        .await;
        let inverse = RuleSource::GeoKey(missing_key("MY-LIST-REGEX", true));
        assert!(
            builder
                .build_rule_matcher(vec![inverse], true, &mut Default::default())
                .await
                .is_none()
        );

        let sources = vec![selected(""), selected("-REGEX")];
        let combined =
            builder.build_rule_matcher(sources, false, &mut Default::default()).await.unwrap();
        assert!(combined.is_match(&pd("www.example.com")));
        assert!(!combined.is_match(&pd("ads1.example.com")));

        let (builder, _) = adguard_builder("/^ads[0-9]+\\.test$/\n@@/^ads1\\.test$/").await;
        let inverse = RuleSource::GeoKey(missing_key("MY-LIST-REGEX", true));
        let matcher =
            builder.build_rule_matcher(vec![inverse], true, &mut Default::default()).await.unwrap();
        assert!(!matcher.is_match(&pd("ads2.test")));
        assert!(matcher.is_match(&pd("ads1.test")));
    }

    #[tokio::test]
    async fn adguard_shared_exceptions_do_not_change_inverse_or_unmarked_sources() {
        let (builder, repo) = adguard_builder("||ad.test^\n@@||a*.test^\n").await;
        let inverted =
            ["MY-LIST", "MY-LIST-WILDCARD"].map(|key| RuleSource::GeoKey(missing_key(key, true)));
        let matcher = builder
            .build_rule_matcher(inverted.into(), false, &mut Default::default())
            .await
            .unwrap();
        assert!(!matcher.is_match(&pd("ad.test")));
        assert!(matcher.is_match(&pd("other.test")));

        // An arbitrary GeoSite file can use the same suffixes.
        write_geo_entry(
            &repo,
            "TEST-WILDCARD",
            "ordinary",
            vec![domain("other.test", &[]), domain("all.example", &["@@"])],
        )
        .await;
        let ordinary = vec![
            RuleSource::GeoKey(geo_key(None)),
            RuleSource::GeoKey(missing_key("TEST-WILDCARD", false)),
        ];
        let matcher =
            builder.build_rule_matcher(ordinary, false, &mut Default::default()).await.unwrap();
        assert!(matcher.is_match(&pd("all.example")));
        assert!(matcher.is_match(&pd("other.test")));
    }

    #[tokio::test]
    async fn duplicate_index_keeps_both_rules_and_breaks_ties_by_id() {
        let builder = empty_builder().await;
        let a = DnsUpstreamConfig::default();
        let b = DnsUpstreamConfig::default();
        let first = DNSRuleConfig {
            id: uuid::Uuid::from_u128(1),
            ..dns_rule(10, vec![manual("a.example"), manual("shared.example")], a.id)
        };
        let second = DNSRuleConfig {
            id: uuid::Uuid::from_u128(2),
            ..dns_rule(10, vec![manual("b.example"), manual("shared.example")], b.id)
        };
        let fallback = DNSRuleConfig {
            id: uuid::Uuid::nil(),
            ..dns_rule(20, vec![], a.id)
        };
        let disabled = DNSRuleConfig {
            enable: false,
            ..dns_rule(1, vec![], uuid::Uuid::new_v4())
        };
        let mut rules = vec![second.clone(), disabled, fallback.clone(), first.clone()];
        for _ in 0..2 {
            let (_, engine, dependencies) = builder
                .build_flow(7, rules.clone(), vec![], vec![], vec![a.clone(), b.clone()])
                .await;
            assert_eq!(engine.iter().count(), 3);
            assert_eq!(dependencies.upstream_ids, HashSet::from([a.id, b.id]));
            for (name, expected) in [
                ("a.example", &first),
                ("b.example", &second),
                ("shared.example", &first),
                ("other.example", &fallback),
            ] {
                let rule = engine.find_match(&pd(name)).unwrap();
                assert_eq!(rule.get_config_id(), expected.id, "{name}");
                assert_eq!(rule.mark().priority, expected.index as u16);
            }
            rules.reverse();
        }
    }

    #[tokio::test]
    async fn missing_geo_key_disables_rule_but_records_every_dependency() {
        let builder = empty_builder().await;
        let upstream = DnsUpstreamConfig::default();
        let missing_a = geo_key(None);
        let missing_b = missing_key("OTHER", true);
        let rule = DNSRuleConfig {
            id: uuid::Uuid::new_v4(),
            name: "missing geo".to_string(),
            index: 10,
            enable: true,
            filter: Default::default(),
            upstream_id: upstream.id,
            mark: Default::default(),
            qos: None,
            source: vec![
                RuleSource::GeoKey(missing_a.clone()),
                RuleSource::GeoKey(missing_b.clone()),
            ],
            flow_id: 7,
            update_at: 0.0,
        };

        let (_, resolve_engine, dependencies) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert_eq!(resolve_engine.iter().count(), 0);
        assert!(dependencies.geo_keys.contains(&missing_a.get_file_cache_key()));
        assert!(dependencies.geo_keys.contains(&missing_b.get_file_cache_key()));
        assert_eq!(dependencies.upstream_ids.len(), 1);
    }

    #[tokio::test]
    async fn missing_geo_key_keeps_manual_domains_in_mixed_rule() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let missing = missing_key("MISSING", false);
        let rule = dns_rule(
            10,
            vec![manual("manual.example"), RuleSource::GeoKey(missing.clone())],
            upstream.id,
        );

        let (_, resolve_engine, dependencies) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert_eq!(resolve_engine.iter().count(), 1);
        assert!(resolve_engine.find_match(&pd("manual.example")).is_some());
        assert!(resolve_engine.find_match(&pd("all.example")).is_none());
        assert!(dependencies.geo_keys.contains(&missing.get_file_cache_key()));
    }

    #[tokio::test]
    async fn empty_geo_key_disables_rule_and_redirect() {
        let repo = SiteCacheRepository::new(GeoCacheDatabase::site_mem().await);
        write_geo_entry(&repo, "TEST", "hash-1", vec![]).await;
        let builder = EngineBuilder::new(Arc::new(SiteMatcherRegistry::new(repo)));
        let upstream = DnsUpstreamConfig::default();
        let rule = dns_rule(10, vec![RuleSource::GeoKey(geo_key(None))], upstream.id);

        let (redirect_engine, resolve_engine, dependencies) = builder
            .build_flow(
                7,
                vec![rule],
                vec![redirect(vec![RuleSource::GeoKey(geo_key(None))])],
                vec![],
                vec![upstream],
            )
            .await;

        assert_eq!(resolve_engine.iter().count(), 0);
        assert!(redirect_engine.lookup(&pd("all.example"), RecordType::A, None).is_none());
        assert!(dependencies.geo_keys.contains(&geo_key(None).get_file_cache_key()));
    }

    #[tokio::test]
    async fn attribute_filter_emptying_geo_key_keeps_only_manual_domains() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let no_match = geo_key(Some("no-such-attribute"));
        let rule = dns_rule(
            10,
            vec![manual("manual.example"), RuleSource::GeoKey(no_match.clone())],
            upstream.id,
        );

        let (_, resolve_engine, _) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert_eq!(resolve_engine.iter().count(), 1);
        assert!(resolve_engine.find_match(&pd("manual.example")).is_some());
        assert!(resolve_engine.find_match(&pd("all.example")).is_none());
        assert!(resolve_engine.find_match(&pd("tagged.example")).is_none());
    }

    #[tokio::test]
    async fn empty_inverse_geo_key_is_skipped_not_match_all() {
        let repo = SiteCacheRepository::new(GeoCacheDatabase::site_mem().await);
        write_geo_entry(&repo, "EMPTY", "hash-1", vec![]).await;
        let builder = EngineBuilder::new(Arc::new(SiteMatcherRegistry::new(repo)));
        let upstream = DnsUpstreamConfig::default();
        let inverse = missing_key("EMPTY", true);
        let inverse_rule = dns_rule(10, vec![RuleSource::GeoKey(inverse.clone())], upstream.id);
        let fallback_rule = dns_rule(20, vec![manual("fallback.example")], upstream.id);

        let (_, resolve_engine, dependencies) = builder
            .build_flow(7, vec![inverse_rule, fallback_rule], vec![], vec![], vec![upstream])
            .await;

        assert_eq!(resolve_engine.iter().count(), 1);
        assert!(
            resolve_engine
                .find_match(&pd("fallback.example"))
                .is_some_and(|rule| rule.order() == 20)
        );
        assert!(dependencies.geo_keys.contains(&inverse.get_file_cache_key()));
    }

    #[tokio::test]
    async fn ineffective_inverse_geo_filter_does_not_shadow_later_rules() {
        let (builder, repo) = builder().await;
        let mut invalid = domain("(invalid", &["tagged"]);
        invalid.match_type = DomainMatchType::Regex;
        write_geo_entry(&repo, "TEST", "hash-2", vec![domain("other.example", &[]), invalid]).await;
        let upstream = DnsUpstreamConfig::default();
        let inverse = GeoConfigKey { inverse: true, ..geo_key(Some("tagged")) };
        let first = dns_rule(10, vec![RuleSource::GeoKey(inverse.clone())], upstream.id);
        let later = dns_rule(20, vec![manual("later.example")], upstream.id);

        let (_, engine, dependencies) =
            builder.build_flow(7, vec![first, later], vec![], vec![], vec![upstream]).await;

        assert!(engine.find_match(&pd("later.example")).is_some_and(|rule| rule.order() == 20));
        assert!(engine.find_match(&pd("unrelated.example")).is_none());
        assert_eq!(engine.iter().count(), 1);
        assert!(dependencies.geo_keys.contains(&inverse.get_file_cache_key()));
    }

    #[tokio::test]
    async fn rule_with_empty_source_stays_match_all() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let rule = dns_rule(10, vec![], upstream.id);

        let (_, resolve_engine, _) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert_eq!(resolve_engine.iter().count(), 1);
        assert!(resolve_engine.find_match(&pd("anything.example")).is_some());
    }

    #[tokio::test]
    async fn redirect_with_missing_geo_key_is_skipped() {
        let builder = empty_builder().await;

        let (redirect_engine, _, _) = builder
            .build_flow(
                7,
                vec![],
                vec![redirect(vec![RuleSource::GeoKey(missing_key("MISSING", false))])],
                vec![],
                vec![],
            )
            .await;

        assert!(redirect_engine.lookup(&pd("anything.example"), RecordType::A, None).is_none());
    }

    #[tokio::test]
    async fn mixed_geo_keys_keep_valid_and_skip_missing() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let valid = geo_key(None);
        let missing = missing_key("MISSING", false);
        let rule = dns_rule(
            10,
            vec![RuleSource::GeoKey(valid.clone()), RuleSource::GeoKey(missing.clone())],
            upstream.id,
        );

        let (_, resolve_engine, dependencies) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert_eq!(resolve_engine.iter().count(), 1);
        assert!(resolve_engine.find_match(&pd("all.example")).is_some());
        assert!(resolve_engine.find_match(&pd("tagged.example")).is_some());
        assert!(resolve_engine.find_match(&pd("other.example")).is_none());
        assert!(dependencies.geo_keys.contains(&valid.get_file_cache_key()));
        assert!(dependencies.geo_keys.contains(&missing.get_file_cache_key()));
    }

    #[tokio::test]
    async fn read_failure_keeps_manual_domains() {
        let pool = GeoCacheDatabase::site_mem().await;
        let repo = SiteCacheRepository::new(pool.clone());
        write_geo_entry(&repo, "TEST", "hash-1", vec![domain("all.example", &[])]).await;
        let builder = EngineBuilder::new(Arc::new(SiteMatcherRegistry::new(repo)));
        let upstream = DnsUpstreamConfig::default();
        let rule = dns_rule(
            10,
            vec![manual("manual.example"), RuleSource::GeoKey(geo_key(None))],
            upstream.id,
        );

        // close the underlying pool: every read from the registry fails
        pool.close().await;

        let (_, resolve_engine, dependencies) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert_eq!(resolve_engine.iter().count(), 1);
        assert!(resolve_engine.find_match(&pd("manual.example")).is_some());
        assert!(resolve_engine.find_match(&pd("all.example")).is_none());
        assert!(dependencies.geo_keys.contains(&geo_key(None).get_file_cache_key()));
    }

    fn direct_rule(index: u32, source: Vec<RuleSource>, upstream_id: uuid::Uuid) -> DNSRuleConfig {
        DNSRuleConfig {
            id: uuid::Uuid::new_v4(),
            name: "direct".to_string(),
            index,
            enable: true,
            filter: Default::default(),
            upstream_id,
            // Direct action: SO_MARK stays 0x8000 regardless of the flow.
            mark: FlowMark::from(0x0100),
            qos: None,
            source,
            flow_id: 7,
            update_at: 0.0,
        }
    }

    fn first_resolver(engine: &ResolveEngine) -> Arc<crate::upstream::pool::PooledResolver> {
        engine.iter().next().expect("expected a resolve rule").1.shared_resolver().clone()
    }

    #[tokio::test]
    async fn shares_resolver_for_same_mark_and_upstream() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let rules = vec![
            dns_rule(10, vec![manual("a.example")], upstream.id),
            dns_rule(20, vec![manual("b.example")], upstream.id),
        ];

        let (_, resolve_engine, _) =
            builder.build_flow(7, rules, vec![], vec![], vec![upstream]).await;

        let mut resolvers = resolve_engine.iter().map(|(_, rule)| rule.shared_resolver().clone());
        let first = resolvers.next().unwrap();
        assert!(resolvers.all(|resolver| Arc::ptr_eq(&first, &resolver)));
    }

    #[tokio::test]
    async fn keeps_resolver_across_builds_and_rebuilds_after_invalidate() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let rule = dns_rule(10, vec![manual("a.example")], upstream.id);

        let (_, first_engine, _) =
            builder.build_flow(7, vec![rule.clone()], vec![], vec![], vec![upstream.clone()]).await;
        let first = first_resolver(&first_engine);

        // Same pool, unchanged upstream: the same resolver is reused.
        let (_, second_engine, _) =
            builder.build_flow(7, vec![rule.clone()], vec![], vec![], vec![upstream.clone()]).await;
        assert!(Arc::ptr_eq(&first, &first_resolver(&second_engine)));

        // UpstreamsChanged evicts the entry; the next build starts fresh.
        builder.invalidate_upstreams(&HashSet::from([upstream.id]));
        let (_, third_engine, _) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;
        assert!(!Arc::ptr_eq(&first, &first_resolver(&third_engine)));
    }

    #[tokio::test]
    async fn different_mark_does_not_share_resolver() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let rule = dns_rule(10, vec![manual("a.example")], upstream.id);

        // KeepGoing rules get marked with their owning flow id, so flows 5
        // and 7 differ in SO_MARK and must not share connections.
        let (_, flow5_engine, _) =
            builder.build_flow(5, vec![rule.clone()], vec![], vec![], vec![upstream.clone()]).await;
        let (_, flow7_engine, _) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert!(!Arc::ptr_eq(&first_resolver(&flow5_engine), &first_resolver(&flow7_engine)));
    }

    #[tokio::test]
    async fn direct_rules_share_across_flows() {
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let rule = direct_rule(10, vec![manual("a.example")], upstream.id);

        // Direct rules always resolve to SO_MARK 0x8000, so different flows
        // hitting the same upstream share one connection pool.
        let (_, flow5_engine, _) =
            builder.build_flow(5, vec![rule.clone()], vec![], vec![], vec![upstream.clone()]).await;
        let (_, flow7_engine, _) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;

        assert!(Arc::ptr_eq(&first_resolver(&flow5_engine), &first_resolver(&flow7_engine)));
    }

    #[tokio::test]
    async fn different_upstream_does_not_share_resolver() {
        let (builder, _) = builder().await;
        let upstream_a = DnsUpstreamConfig::default();
        let upstream_b = DnsUpstreamConfig::default();

        let rules = vec![
            dns_rule(10, vec![manual("a.example")], upstream_a.id),
            dns_rule(20, vec![manual("b.example")], upstream_b.id),
        ];
        let (_, resolve_engine, _) =
            builder.build_flow(7, rules, vec![], vec![], vec![upstream_a, upstream_b]).await;

        let mut resolvers = resolve_engine.iter().map(|(_, rule)| rule.shared_resolver().clone());
        let first = resolvers.next().unwrap();
        assert!(resolvers.all(|resolver| !Arc::ptr_eq(&first, &resolver)));
    }

    #[tokio::test]
    async fn pool_key_matches_legacy_mark_computation() {
        // Every pooled resolver key must equal the per-rule mark the legacy
        // code applied: `SocketMark::get_dns_mark(mark, flow_id)`. This pins the SO_MARK put
        // on shared upstream connections to exactly the old per-rule value.
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let upstream_id = upstream.id;
        let keepgoing5 = dns_rule(10, vec![manual("a.example")], upstream_id);
        let keepgoing7 = dns_rule(20, vec![manual("b.example")], upstream_id);
        let direct = direct_rule(30, vec![manual("c.example")], upstream_id);
        let redirect_to_5 = DNSRuleConfig {
            mark: FlowMark::from(0x0305),
            ..dns_rule(40, vec![manual("d.example")], upstream_id)
        };

        let (_, flow5_engine, _) =
            builder.build_flow(5, vec![keepgoing5], vec![], vec![], vec![upstream.clone()]).await;
        let (_, flow7_engine, _) = builder
            .build_flow(7, vec![keepgoing7, direct, redirect_to_5], vec![], vec![], vec![upstream])
            .await;
        let _ = (first_resolver(&flow5_engine), first_resolver(&flow7_engine));

        let mut keys = builder.resolvers.keys();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                (SocketMark::get_dns_mark(FlowMark::from(0x0100), 7), upstream_id), // direct: 0x8000
                (SocketMark::get_dns_mark(FlowMark::default(), 5), upstream_id), // keepgoing flow 5: 0x8005
                (SocketMark::get_dns_mark(FlowMark::default(), 7), upstream_id), // keepgoing flow 7: 0x8007
            ],
        );
    }

    #[tokio::test]
    async fn flow_change_without_invalidate_routes_by_new_flow() {
        // RulesChanged does a ResolveOnly refresh and never invalidates: a rule
        // moved to another flow must still be served by a resolver carrying the
        // new flow's mark while the old runtime is still serving queries.
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let upstream_id = upstream.id;
        let rule = dns_rule(10, vec![manual("a.example")], upstream_id);

        let (_, flow5_engine, _) =
            builder.build_flow(5, vec![rule.clone()], vec![], vec![], vec![upstream.clone()]).await;
        let first = first_resolver(&flow5_engine);

        let (_, flow7_engine, _) =
            builder.build_flow(7, vec![rule], vec![], vec![], vec![upstream]).await;
        let second = first_resolver(&flow7_engine);

        assert!(!Arc::ptr_eq(&first, &second));
        let mut keys = builder.resolvers.keys();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                (SocketMark::get_dns_mark(FlowMark::default(), 5), upstream_id),
                (0x8007, upstream_id)
            ],
        );
    }

    #[tokio::test]
    async fn keepgoing_and_redirect_to_same_flow_share() {
        // A KeepGoing rule in flow 5 and a Redirect-to-flow-5 rule in flow 7
        // compute the same SO_MARK (0x8005), so the legacy behaviour already
        // sent both through the same marked path and pooling must share them.
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let keepgoing5 = dns_rule(10, vec![manual("a.example")], upstream.id);
        let redirect_to_5 = DNSRuleConfig {
            mark: FlowMark::from(0x0305),
            ..dns_rule(20, vec![manual("b.example")], upstream.id)
        };

        let (_, flow5_engine, _) =
            builder.build_flow(5, vec![keepgoing5], vec![], vec![], vec![upstream.clone()]).await;
        let (_, flow7_engine, _) =
            builder.build_flow(7, vec![redirect_to_5], vec![], vec![], vec![upstream]).await;

        assert!(Arc::ptr_eq(&first_resolver(&flow5_engine), &first_resolver(&flow7_engine)));
    }

    #[tokio::test]
    async fn different_actions_in_same_flow_do_not_share_resolver() {
        // The SO_MARK is the routing identity: KeepGoing in flow 7 marks
        // 0x8007 but Direct in the same flow marks 0x8000. Keying by the
        // owning flow alone would merge them into one pool and the first-built
        // resolver would serve the other rule with the wrong mark.
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let keepgoing = dns_rule(10, vec![manual("a.example")], upstream.id);
        let direct = direct_rule(20, vec![manual("b.example")], upstream.id);

        let (_, resolve_engine, _) =
            builder.build_flow(7, vec![keepgoing, direct], vec![], vec![], vec![upstream]).await;

        let mut resolvers = resolve_engine.iter().map(|(_, rule)| rule.shared_resolver().clone());
        let first = resolvers.next().unwrap();
        assert!(resolvers.all(|resolver| !Arc::ptr_eq(&first, &resolver)));
    }

    #[tokio::test]
    async fn redirect_marks_target_flow_not_owning_flow() {
        // Redirect rules are marked with their *target* flow id: in flow 7 a
        // KeepGoing rule (0x8007) and a Redirect->5 rule (0x8005) must not
        // share, even though both belong to flow 7.
        let (builder, _) = builder().await;
        let upstream = DnsUpstreamConfig::default();
        let upstream_id = upstream.id;
        let keepgoing = dns_rule(10, vec![manual("a.example")], upstream_id);
        let redirect_to_5 = DNSRuleConfig {
            mark: FlowMark::from(0x0305),
            ..dns_rule(20, vec![manual("b.example")], upstream_id)
        };

        let (_, resolve_engine, _) = builder
            .build_flow(7, vec![keepgoing, redirect_to_5], vec![], vec![], vec![upstream])
            .await;

        let mut resolvers = resolve_engine.iter().map(|(_, rule)| rule.shared_resolver().clone());
        let first = resolvers.next().unwrap();
        assert!(resolvers.all(|resolver| !Arc::ptr_eq(&first, &resolver)));
        let mut keys = builder.resolvers.keys();
        keys.sort();
        assert_eq!(keys, vec![(0x8005, upstream_id), (0x8007, upstream_id)]);
    }
}
