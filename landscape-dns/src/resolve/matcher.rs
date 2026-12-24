use std::sync::Arc;

use landscape_common::domain::dns::{
    domain::normalize_domain_string,
    rule::{DomainConfig, DomainMatchType},
};

use crate::domain::ParsedDomain;

pub use landscape_core::geo_cache::DomainMatcher;

#[derive(Debug)]
pub(super) struct Literal {
    pub name: Arc<str>,
    pub subdomains: bool,
}

#[derive(Debug)]
pub struct RuntimeRuleMatcher {
    pub(super) literals: Box<[Literal]>,
    patterns: Option<Box<DomainMatcher>>,
    positive_geo: Box<[Arc<DomainMatcher>]>,
    negative_geo: Box<[Arc<DomainMatcher>]>,
    match_all: bool,
}

impl RuntimeRuleMatcher {
    pub fn new(
        manual: Vec<DomainConfig>,
        mut positive_geo: Vec<Arc<DomainMatcher>>,
        mut negative_geo: Vec<Arc<DomainMatcher>>,
        match_all: bool,
    ) -> Self {
        // A Full/Domain-only rule needs no regex/keyword automata. Keep its
        // normalized strings shareable with the engine-wide literal index.
        let mut literals = Vec::new();
        let mut patterns = Vec::new();
        for config in manual {
            match config.match_type {
                DomainMatchType::Full | DomainMatchType::Domain => {
                    let subdomains = config.match_type == DomainMatchType::Domain;
                    let name = normalize_domain_string(config.value);
                    if name.is_empty() {
                        continue;
                    }
                    if subdomains && !name.is_ascii() {
                        tracing::warn!(%name, "skipped non-ascii domain rule");
                        continue;
                    }
                    literals.push(Literal { name: name.into(), subdomains });
                }
                DomainMatchType::Plain | DomainMatchType::Regex => patterns.push(config),
            }
        }
        let patterns = if patterns.is_empty() {
            None
        } else {
            let matcher = DomainMatcher::new(patterns);
            (!matcher.is_empty()).then(|| Box::new(matcher))
        };
        positive_geo.retain(|matcher| !matcher.is_empty());
        negative_geo.retain(|matcher| !matcher.is_empty());
        Self {
            literals: literals.into_boxed_slice(),
            patterns,
            positive_geo: positive_geo.into_boxed_slice(),
            negative_geo: negative_geo.into_boxed_slice(),
            match_all,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.literals.is_empty() && !self.has_other_sources()
    }

    /// Single-rule API. Engines match all literal sources in one index.
    pub fn is_match(&self, domain: &ParsedDomain) -> bool {
        let name = domain.name();
        self.literals.iter().any(|literal| {
            name == &*literal.name
                || (literal.subdomains
                    && name
                        .strip_suffix(&*literal.name)
                        .is_some_and(|prefix| prefix.ends_with('.')))
        }) || self.matches_other_sources(name)
    }

    pub(super) fn has_other_sources(&self) -> bool {
        self.match_all
            || self.patterns.is_some()
            || !self.positive_geo.is_empty()
            || !self.negative_geo.is_empty()
    }

    /// Intended semantics for inverse (negative) geo keys: an inverse key is
    /// no longer expanded at compile time into "the union of domains from all
    /// same-name keys except the excluded one". Instead it matches at runtime
    /// by "not in the excluded key", i.e. it matches every domain except those
    /// in the excluded key. Note: under this semantics an inverse rule behaves
    /// like a near match-all and may shadow later rules; this is expected.
    /// Only non-empty matchers can enter `negative_geo`. Missing or ineffective
    /// keys therefore cannot create an empty exclusion set.
    pub(super) fn matches_other_sources(&self, name: &str) -> bool {
        self.match_all
            || self.patterns.as_ref().is_some_and(|matcher| matcher.is_match_normalized(name))
            || self.positive_geo.iter().any(|matcher| matcher.is_match_normalized(name))
            || (!self.negative_geo.is_empty()
                && !self.negative_geo.iter().any(|matcher| matcher.is_match_normalized(name)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use landscape_common::domain::dns::rule::{DomainConfig, DomainMatchType};

    use super::{DomainMatcher, RuntimeRuleMatcher};
    use crate::domain::ParsedDomain;

    fn pd(name: &str) -> ParsedDomain {
        ParsedDomain::new(name).unwrap()
    }

    fn full(value: &str) -> DomainConfig {
        DomainConfig {
            match_type: DomainMatchType::Full,
            value: value.to_string(),
        }
    }

    fn geo(value: &str) -> Arc<DomainMatcher> {
        Arc::new(DomainMatcher::new(vec![full(value)]))
    }

    #[test]
    fn manual_regex_set_size_limit_preserves_other_rule_types() {
        use DomainMatchType::{Domain, Plain, Regex};

        // The two Unicode classes fit separately but exceed the combined
        // set's size limit. The small regex verifies that the set was dropped.
        let matcher = RuntimeRuleMatcher::new(
            vec![
                full("exact.example"),
                DomainConfig { match_type: Domain, value: "suffix.example".into() },
                DomainConfig { match_type: Plain, value: "keyword".into() },
                DomainConfig { match_type: Regex, value: r"^a\w{150}$".into() },
                DomainConfig { match_type: Regex, value: r"^b\w{150}$".into() },
                DomainConfig {
                    match_type: Regex,
                    value: r"^regex-only\.example$".into(),
                },
            ],
            vec![],
            vec![],
            false,
        );

        assert!(!matcher.is_empty());
        assert!(matcher.is_match(&pd("exact.example")));
        assert!(matcher.is_match(&pd("sub.suffix.example")));
        assert!(matcher.is_match(&pd("has-keyword.example")));
        assert!(!matcher.is_match(&pd("sub.exact.example")));
        assert!(!matcher.is_match(&pd("regex-only.example")));
    }

    #[test]
    fn runtime_rule_matcher_combines_manual_positive_and_negative_sources() {
        let matcher = RuntimeRuleMatcher::new(
            vec![full("manual.example")],
            vec![geo("positive.example")],
            vec![geo("excluded.example")],
            false,
        );

        assert!(matcher.is_match(&pd("manual.example")));
        assert!(matcher.is_match(&pd("positive.example")));
        assert!(matcher.is_match(&pd("other.example")));
        assert!(!matcher.is_match(&pd("excluded.example")));
    }

    #[test]
    fn positive_match_overrides_a_negative_geo_match() {
        let matcher = RuntimeRuleMatcher::new(
            vec![],
            vec![geo("shared.example")],
            vec![geo("shared.example")],
            false,
        );

        assert!(matcher.is_match(&pd("shared.example")));
    }

    #[test]
    fn ineffective_sources_do_not_imply_match_all() {
        use DomainMatchType::{Domain, Plain, Regex};

        let empty = RuntimeRuleMatcher::new(
            vec![
                full(""),
                full("."),
                DomainConfig { match_type: Domain, value: "例子.example".into() },
                DomainConfig { match_type: Plain, value: String::new() },
                DomainConfig { match_type: Regex, value: "[".into() },
            ],
            vec![geo("")],
            vec![geo("")],
            false,
        );
        assert!(empty.is_empty());
        assert!(!empty.is_match(&pd("example.com")));
        let explicit = RuntimeRuleMatcher::new(vec![], vec![], vec![], true);
        assert!(!explicit.is_empty());
        assert!(explicit.is_match(&pd("example.com")));
    }
}
