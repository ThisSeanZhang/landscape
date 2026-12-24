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
        positive_geo: Vec<Arc<DomainMatcher>>,
        negative_geo: Vec<Arc<DomainMatcher>>,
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
                    if subdomains && !name.is_ascii() {
                        tracing::warn!(%name, "skipped non-ascii domain rule");
                        continue;
                    }
                    literals.push(Literal { name: name.into(), subdomains });
                }
                DomainMatchType::Plain | DomainMatchType::Regex => patterns.push(config),
            }
        }
        Self {
            literals: literals.into_boxed_slice(),
            patterns: (!patterns.is_empty()).then(|| Box::new(DomainMatcher::new(patterns))),
            positive_geo: positive_geo.into_boxed_slice(),
            negative_geo: negative_geo.into_boxed_slice(),
            match_all,
        }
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
    /// Also note: the builder never produces a matcher whose only source is an
    /// empty or missing inverse key — such a rule is skipped entirely (see
    /// `EngineBuilder::build_rule_matcher`), so the "empty negative matches
    /// everything" behavior below only exists when this struct is constructed
    /// directly (e.g. in tests) and must not be reintroduced through the
    /// builder.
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

    #[test]
    fn runtime_rule_matcher_combines_manual_positive_and_negative_sources() {
        let matcher = RuntimeRuleMatcher::new(
            vec![full("manual.example")],
            vec![Arc::new(DomainMatcher::new(vec![full("positive.example")]))],
            vec![Arc::new(DomainMatcher::new(vec![full("excluded.example")]))],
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
            vec![Arc::new(DomainMatcher::new(vec![full("shared.example")]))],
            vec![Arc::new(DomainMatcher::new(vec![full("shared.example")]))],
            false,
        );

        assert!(matcher.is_match(&pd("shared.example")));
    }

    #[test]
    fn empty_positive_and_negative_geo_matchers_keep_defined_semantics() {
        let positive_empty = RuntimeRuleMatcher::new(
            vec![],
            vec![Arc::new(DomainMatcher::new(vec![]))],
            vec![],
            false,
        );
        let negative_empty = RuntimeRuleMatcher::new(
            vec![],
            vec![],
            vec![Arc::new(DomainMatcher::new(vec![]))],
            false,
        );

        assert!(!positive_empty.is_match(&pd("example.com")));
        assert!(negative_empty.is_match(&pd("example.com")));
    }
}
