use std::collections::BTreeMap;

use crate::domain::ParsedDomain;
use crate::resolve::{index::RuleIndex, rule::DNSResolveRuntime};

#[derive(Debug, Default)]
pub struct ResolveEngine {
    rules: Vec<(u32, DNSResolveRuntime)>,
    index: RuleIndex,
}

impl ResolveEngine {
    pub fn new(rules: BTreeMap<u32, DNSResolveRuntime>) -> Self {
        let index = RuleIndex::new(rules.values().map(|rule| &rule.matcher));
        Self { rules: rules.into_iter().collect(), index }
    }

    pub fn find_match(&self, domain: &ParsedDomain) -> Option<&DNSResolveRuntime> {
        self.find_match_normalized(domain.name())
    }

    pub(crate) fn find_match_normalized(&self, name: &str) -> Option<&DNSResolveRuntime> {
        let position =
            self.index.find(name, 0, |i| self.rules[i].1.matcher.matches_other_sources(name))?;
        Some(&self.rules[position].1)
    }

    pub fn get(&self, order: u32) -> Option<&DNSResolveRuntime> {
        let position = self.rules.binary_search_by_key(&order, |(key, _)| *key).ok()?;
        Some(&self.rules[position].1)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u32, &DNSResolveRuntime)> {
        self.rules.iter().map(|(order, rule)| (order, rule))
    }
}
