use uuid::Uuid;

use crate::domain::ParsedDomain;
use crate::resolve::{index::RuleIndex, rule::DnsResolveRuntime};

#[derive(Debug, Default)]
pub struct ResolveEngine {
    rules: Vec<(u32, DnsResolveRuntime)>,
    index: RuleIndex,
}

// Priority is not unique within a flow. Break ties independently of DB row order.
fn rule_key((order, rule): &(u32, DnsResolveRuntime)) -> (u32, Uuid) {
    (*order, rule.get_config_id())
}

impl ResolveEngine {
    pub fn new(mut rules: Vec<(u32, DnsResolveRuntime)>) -> Self {
        rules.sort_unstable_by_key(rule_key);
        let index = RuleIndex::new(rules.iter().map(|(_, rule)| &rule.matcher));
        Self { rules, index }
    }

    pub fn find_match(&self, domain: &ParsedDomain) -> Option<&DnsResolveRuntime> {
        self.find_match_normalized(domain.name())
    }

    pub(crate) fn find_match_normalized(&self, name: &str) -> Option<&DnsResolveRuntime> {
        let position =
            self.index.find(name, 0, |i| self.rules[i].1.matcher.matches_other_sources(name))?;
        Some(&self.rules[position].1)
    }

    pub fn get(&self, key: (u32, Uuid)) -> Option<&DnsResolveRuntime> {
        let position = self.rules.binary_search_by_key(&key, rule_key).ok()?;
        Some(&self.rules[position].1)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u32, &DnsResolveRuntime)> {
        self.rules.iter().map(|(order, rule)| (order, rule))
    }
}
