use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use super::matcher::RuntimeRuleMatcher;

// Positions are in policy order. Keep all matches for a key: a redirect
// backed by live interface addresses can decline a query at lookup time.
#[derive(Debug)]
enum Positions {
    One(usize),
    Many(Vec<usize>),
}

impl Positions {
    fn push(&mut self, position: usize) {
        match self {
            Self::One(first) => *self = Self::Many(vec![*first, position]),
            Self::Many(positions) => positions.push(position),
        }
    }

    fn first_from(&self, start: usize) -> Option<usize> {
        match self {
            Self::One(position) => (*position >= start).then_some(*position),
            Self::Many(positions) => {
                let offset = positions.partition_point(|&p| p < start);
                positions.get(offset).copied()
            }
        }
    }
}

/// A query probes its full name and label-boundary suffixes once across all
/// rules. Only sources that cannot be indexed (GeoSite, patterns, match-all)
/// still require ordered evaluation, and only before the first literal hit.
#[derive(Debug, Default)]
pub(super) struct RuleIndex {
    exact: HashMap<Arc<str>, Positions>,
    suffix: HashMap<Arc<str>, Positions>,
    tlds: HashSet<Box<str>>,
    other: Vec<usize>,
}

impl RuleIndex {
    pub fn new<'a>(matchers: impl Iterator<Item = &'a RuntimeRuleMatcher>) -> Self {
        let mut index = Self::default();
        for (position, matcher) in matchers.enumerate() {
            if matcher.has_other_sources() {
                index.other.push(position);
            }
            for literal in &matcher.literals {
                let tld = literal.name.rsplit('.').next().unwrap_or_default();
                if !index.tlds.contains(tld) {
                    index.tlds.insert(tld.into());
                }
                let table = if literal.subdomains { &mut index.suffix } else { &mut index.exact };
                table
                    .entry(literal.name.clone())
                    .and_modify(|positions| positions.push(position))
                    .or_insert(Positions::One(position));
            }
        }
        index
    }

    pub fn find(
        &self,
        name: &str,
        start: usize,
        matches_other: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let literal = self.first_literal(name, start);
        let offset = if start == 0 { 0 } else { self.other.partition_point(|&p| p < start) };
        for &position in &self.other[offset..] {
            if literal.is_some_and(|hit| position >= hit) {
                break;
            }
            if matches_other(position) {
                return Some(position);
            }
        }
        literal
    }

    fn first_literal(&self, name: &str, start: usize) -> Option<usize> {
        if self.tlds.is_empty() || !self.tlds.contains(name.rsplit('.').next().unwrap_or_default())
        {
            return None;
        }

        let first = |positions: &Positions| positions.first_from(start);
        let mut best = self.exact.get(name).and_then(first);
        if !self.suffix.is_empty() {
            let mut suffix = name;
            loop {
                if let Some(hit) = self.suffix.get(suffix).and_then(first) {
                    best = Some(best.map_or(hit, |old| old.min(hit)));
                }
                let Some((_, rest)) = suffix.split_once('.') else { break };
                suffix = rest;
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domain::ParsedDomain, resolve::matcher::DomainMatcher};
    use landscape_common::domain::dns::rule::{DomainConfig, DomainMatchType::*};

    #[test]
    fn indexed_order_agrees_with_linear_matchers_at_every_resume_position() {
        let config = |match_type, value: &str| DomainConfig { match_type, value: value.into() };
        let geo = Arc::new(DomainMatcher::new(vec![config(Domain, "excluded.test")]));
        let mut rules = Vec::new();
        let mut reference = Vec::new();
        let mut push = |manual: Vec<DomainConfig>, positive: bool, negative: bool, all| {
            reference.push((DomainMatcher::new(manual.clone()), positive, negative, all));
            rules.push(RuntimeRuleMatcher::new(
                manual,
                positive.then(|| geo.clone()).into_iter().collect(),
                negative.then(|| geo.clone()).into_iter().collect(),
                all,
            ));
        };
        // Cross the word boundary to exercise large policies as well as
        // duplicate keys, mixed sources and shorter suffixes winning first.
        for i in 0..70 {
            push(vec![config(Full, &format!("host-{i}.example"))], false, false, false);
        }
        push(vec![config(Domain, "Zone.EXAMPLE.."), config(Plain, "Keyword")], false, false, false);
        push(
            vec![config(Full, "www.zone.example"), config(Regex, r"^re\d+\.")],
            false,
            false,
            false,
        );
        push(vec![config(Domain, "www.zone.example")], true, false, false);
        push(vec![config(Full, "www.excluded.test")], false, true, false);
        push(vec![config(Full, "exact.test"), config(Domain, "ZONE.example")], false, false, false);
        push(vec![config(Full, "exact.test")], false, false, false);
        push(vec![], false, false, true);

        let index = RuleIndex::new(rules.iter());
        for input in [
            "host-0.example",
            "host-69.example",
            "nohost-69.example",
            "zone.example",
            "WWW.Zone.Example.",
            "child.www.zone.example",
            "badzone.example",
            "exact.test",
            "else.exact.test",
            "www.excluded.test",
            "sub.excluded.test",
            "mykeyword.test",
            "re45.excluded.test",
            "unrelated.org",
            ".",
        ] {
            let domain = ParsedDomain::new(input).unwrap();
            let name = domain.name();
            let in_geo = geo.is_match_normalized(name);
            let matches: Vec<_> = reference
                .iter()
                .enumerate()
                .filter_map(|(i, (manual, pos, neg, all))| {
                    let hit = *all
                        || manual.is_match_normalized(name)
                        || (*pos && in_geo)
                        || (*neg && !in_geo);
                    assert_eq!(rules[i].is_match(&domain), hit, "rule {i} for {input}");
                    hit.then_some(i)
                })
                .collect();
            for start in 0..=rules.len() {
                let got = index.find(name, start, |i| rules[i].matches_other_sources(name));
                assert_eq!(
                    got,
                    matches.iter().copied().find(|&i| i >= start),
                    "{input} from {start}"
                );
            }
        }
    }
}
