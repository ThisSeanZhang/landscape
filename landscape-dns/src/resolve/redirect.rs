use std::{net::IpAddr, sync::Arc};

use hickory_proto::rr::{Record, RecordType};
use uuid::Uuid;

use landscape_common::system::metric::dns::DnsOutcome;

use crate::domain::ParsedDomain;
use crate::resolve::{
    answer::{DnsQueryAnswer, response_code_for},
    index::RuleIndex,
    local::LocalDnsAnswerProvider,
    rule::DNSRedirectRuntime,
};

/// Outcome of a matched redirect rule. `redirect_id` and
/// `dynamic_redirect_source` identify the rule for the check API.
#[derive(Debug)]
pub struct RedirectAnswer {
    pub records: Vec<Record>,
    pub outcome: DnsOutcome,
    pub redirect_id: Option<Uuid>,
    pub dynamic_redirect_source: Option<String>,
}

impl RedirectAnswer {
    /// The protocol response code this redirect answer implies: redirect
    /// answers are served with NoError (including empty/blocked ones), the
    /// same behavior the live path had before.
    pub fn response_code(&self) -> hickory_proto::op::ResponseCode {
        response_code_for(self.outcome)
    }
}

/// Whitelist of metadata-only query types that carry no redirect answer and
/// can be passed through to the upstream resolver on rules that opt out of
/// intercepting them. Every other type (A/AAAA/HTTPS/SVCB/CNAME/PTR/...)
/// stays intercepted: a pass-through could leak real addresses or let
/// clients bypass the redirect.
fn is_pass_through_query_type(query_type: RecordType) -> bool {
    matches!(
        query_type,
        RecordType::NS | RecordType::SOA | RecordType::TXT | RecordType::MX | RecordType::CAA
    )
}

/// Selection is separate from building records: snapshot migration only
/// needs to know whether a redirect claims the key. Keep the exact address
/// snapshot used to make that decision for live answers.
pub(crate) struct RedirectMatch<'a> {
    rule: &'a DNSRedirectRuntime,
    local_addrs: Option<Arc<Vec<IpAddr>>>,
}

impl RedirectMatch<'_> {
    pub fn answer(self, domain: &ParsedDomain, query_type: RecordType) -> DnsQueryAnswer {
        let records = match self.local_addrs {
            Some(addrs) => self.rule.lookup_with_addrs(domain, query_type, &addrs),
            None => self.rule.lookup(domain, query_type),
        };
        let outcome = if self.rule.is_block() { DnsOutcome::Block } else { DnsOutcome::Local };
        DnsQueryAnswer::local(records, outcome, response_code_for(outcome))
    }
}

#[derive(Debug, Default)]
pub struct RedirectEngine {
    rules: Vec<DNSRedirectRuntime>,
    index: RuleIndex,
}

impl RedirectEngine {
    pub fn new(rules: Vec<DNSRedirectRuntime>) -> Self {
        let index = RuleIndex::new(rules.iter().map(|rule| &rule.matcher));
        Self { rules, index }
    }

    pub fn lookup(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
        local_answer_provider: Option<&Arc<dyn LocalDnsAnswerProvider>>,
    ) -> Option<RedirectAnswer> {
        let selected = self.select(domain.name(), query_type, local_answer_provider)?;
        let rule = selected.rule;
        let answer = selected.answer(domain, query_type);
        Some(RedirectAnswer {
            records: answer.dns.records,
            outcome: answer.outcome,
            redirect_id: rule.redirect_id,
            dynamic_redirect_source: rule.dynamic_redirect_source.clone(),
        })
    }

    pub(crate) fn select(
        &self,
        name: &str,
        query_type: RecordType,
        local_answer_provider: Option<&Arc<dyn LocalDnsAnswerProvider>>,
    ) -> Option<RedirectMatch<'_>> {
        let mut start = 0;
        while let Some(position) =
            self.index.find(name, start, |i| self.rules[i].matcher.matches_other_sources(name))
        {
            let rule = &self.rules[position];
            if rule.uses_local_answer_provider() {
                start = position + 1;
                let Some(provider) = local_answer_provider else { continue };
                let addrs = provider.load_local_answer_addrs(query_type);
                if !addrs.iter().any(|ip| DNSRedirectRuntime::answers_type(ip, query_type)) {
                    continue;
                }
                return Some(RedirectMatch { rule, local_addrs: Some(addrs) });
            }

            // Opted-out metadata queries stop here. Unlike a provider with
            // no usable addresses, they must not reach a later redirect.
            if !rule.is_block()
                && !rule.blocks_metadata_queries()
                && is_pass_through_query_type(query_type)
            {
                return None;
            }
            return Some(RedirectMatch { rule, local_addrs: None });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    use hickory_proto::rr::{RData, RecordType, rdata::A};

    use landscape_common::domain::dns::{
        redirect::DnsRedirectAnswerMode,
        rule::{DomainConfig, DomainMatchType},
    };

    use crate::resolve::matcher::RuntimeRuleMatcher;
    use crate::resolve::rule::RedirectRuleParams;

    use super::*;

    fn pd(name: &str) -> ParsedDomain {
        ParsedDomain::new(name).unwrap()
    }

    fn static_rule(addrs: Vec<IpAddr>, block_metadata_queries: bool) -> DNSRedirectRuntime {
        DNSRedirectRuntime::new(RedirectRuleParams {
            redirect_id: None,
            dynamic_redirect_source: None,
            answer_mode: DnsRedirectAnswerMode::StaticIps,
            matcher: RuntimeRuleMatcher::new(
                vec![DomainConfig {
                    match_type: DomainMatchType::Full,
                    value: "example.com".to_string(),
                }],
                vec![],
                vec![],
                false,
            ),
            result_info: addrs,
            ttl_secs: 60,
            block_metadata_queries,
        })
    }

    fn provider(addrs: Vec<IpAddr>) -> Arc<dyn LocalDnsAnswerProvider> {
        struct MockProvider {
            addrs: Vec<IpAddr>,
        }
        impl LocalDnsAnswerProvider for MockProvider {
            fn load_local_answer_addrs(&self, query_type: RecordType) -> Arc<Vec<IpAddr>> {
                Arc::new(
                    self.addrs
                        .iter()
                        .copied()
                        .filter(|addr| {
                            matches!(
                                (addr, query_type),
                                (IpAddr::V4(_), RecordType::A) | (IpAddr::V6(_), RecordType::AAAA)
                            )
                        })
                        .collect(),
                )
            }
        }
        Arc::new(MockProvider { addrs })
    }

    #[test]
    fn metadata_pass_through_is_off_by_default() {
        let engine = RedirectEngine::new(vec![static_rule(
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            true,
        )]);

        // Default (strict): metadata queries stay intercepted.
        for ty in
            [RecordType::NS, RecordType::SOA, RecordType::TXT, RecordType::MX, RecordType::CAA]
        {
            let answer = engine.lookup(&pd("example.com."), ty, None).unwrap();
            assert!(answer.records.is_empty(), "{ty:?} should be intercepted by default");
            assert_eq!(answer.outcome, DnsOutcome::Local);
        }
    }

    #[test]
    fn static_ips_rule_passes_through_metadata_queries_when_opted_out() {
        let engine = RedirectEngine::new(vec![static_rule(
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            false,
        )]);

        // Address queries keep the redirect answer.
        let answer = engine.lookup(&pd("example.com."), RecordType::A, None).unwrap();
        assert_eq!(answer.records.len(), 1);
        assert!(matches!(answer.records[0].data, RData::A(A(_))));
        assert_eq!(answer.outcome, DnsOutcome::Local);

        // AAAA/HTTPS/SVCB/CNAME/PTR stay intercepted with an empty answer.
        for ty in [
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::CNAME,
            RecordType::PTR,
        ] {
            let answer = engine.lookup(&pd("example.com."), ty, None).unwrap();
            assert!(answer.records.is_empty(), "{ty:?} should be intercepted");
        }

        // Metadata queries pass through to upstream.
        for ty in
            [RecordType::NS, RecordType::SOA, RecordType::TXT, RecordType::MX, RecordType::CAA]
        {
            assert!(
                engine.lookup(&pd("example.com."), ty, None).is_none(),
                "{ty:?} should pass through"
            );
        }
    }

    #[test]
    fn pass_through_wins_over_later_broader_rule() {
        let engine = RedirectEngine::new(vec![
            static_rule(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))], false),
            static_rule(vec![], true),
        ]);

        // A matching first rule that opts out passes metadata queries through
        // even if a later, broader rule would have intercepted them.
        for ty in
            [RecordType::NS, RecordType::SOA, RecordType::TXT, RecordType::MX, RecordType::CAA]
        {
            assert!(
                engine.lookup(&pd("example.com."), ty, None).is_none(),
                "{ty:?} should pass through without consulting later rules"
            );
        }

        // Address queries still hit the first rule's redirect answer.
        let answer = engine.lookup(&pd("example.com."), RecordType::A, None).unwrap();
        assert_eq!(answer.records.len(), 1);
    }

    #[test]
    fn block_rule_intercepts_all_query_types() {
        let engine = RedirectEngine::new(vec![static_rule(vec![], false)]);

        for ty in [RecordType::A, RecordType::NS, RecordType::TXT, RecordType::AAAA] {
            let answer = engine.lookup(&pd("example.com."), ty, None).unwrap();
            assert!(answer.records.is_empty(), "{ty:?} should be blocked");
            assert_eq!(answer.outcome, DnsOutcome::Block);
        }
    }

    #[test]
    fn all_local_ips_rule_keeps_passing_through_metadata_queries() {
        let rule = DNSRedirectRuntime::new(RedirectRuleParams {
            redirect_id: None,
            dynamic_redirect_source: None,
            answer_mode: DnsRedirectAnswerMode::AllLocalIps,
            matcher: RuntimeRuleMatcher::new(
                vec![DomainConfig {
                    match_type: DomainMatchType::Full,
                    value: "example.com".to_string(),
                }],
                vec![],
                vec![],
                false,
            ),
            result_info: vec![],
            ttl_secs: 60,
            block_metadata_queries: true,
        });
        let engine = RedirectEngine::new(vec![rule]);
        let provider = provider(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))]);

        let answer = engine.lookup(&pd("example.com."), RecordType::A, Some(&provider)).unwrap();
        assert_eq!(answer.records.len(), 1);

        assert!(engine.lookup(&pd("example.com."), RecordType::NS, Some(&provider)).is_none());
    }
}
