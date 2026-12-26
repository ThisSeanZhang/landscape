//! Hostname patterns with `*`. They become regexes, so a list may only hold as
//! many as the matcher can compile. The flat importer skips oversized blocks
//! and rejects oversized exceptions. The keyed importer can keep the previous
//! version of each affected key.

use std::collections::{BTreeSet, HashSet};

use landscape_common::domain::geo::GEO_SITE_EXCEPTION_ATTRIBUTE;
use regex::RegexSet;

use super::{
    DomainMatchType, GeoError, GeoSiteFileConfig, MAX_DOMAIN_LEN, RuleSet, check_cancelled,
    is_valid_dns_domain, regex_rules::matchable_regexes,
};

/// Typical patterns need about 1 KiB each and the matcher allows 10 MiB in
/// total. Counting first avoids the memory needed to try far larger sets.
const MAX_WILDCARDS: usize = 10_000;

const HOSTNAME_CHARS: &str = "[a-z0-9_.-]*";
/// Also matches a `*`, to compare a pattern with another pattern.
const PATTERN_CHARS: &str = "[a-z0-9_.*-]*";

#[derive(Debug, Default)]
pub(super) struct WildcardSet(BTreeSet<Wildcard>);

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Wildcard {
    pattern: String,
    /// Anchored at the start of the hostname, which excludes subdomains.
    full: bool,
}

/// Active `@@` rules with `*`.
#[derive(Debug, Default)]
pub(super) struct WildcardExceptions {
    pub(super) rules: Vec<Wildcard>,
    covering: RegexSet,
}

impl WildcardExceptions {
    pub(super) fn new(wildcards: WildcardSet) -> Result<Self, String> {
        let rules = wildcards.into_compilable()?;
        let covering = RegexSet::new(rules.iter().map(|rule| rule.to_regex(PATTERN_CHARS)))
            .map_err(|error| error.to_string())?;
        Ok(Self { rules, covering })
    }

    /// Whether one exception allows every name that the blocking rule for
    /// `pattern`, a domain or a wildcard, can match.
    pub(super) fn cover(&self, full: bool, pattern: &str) -> bool {
        !self.rules.is_empty()
            && self.covering.matches(pattern).iter().any(|index| {
                let exception = &self.rules[index];
                // Only a leading `*` lets an anchored exception reach subdomains.
                full || !exception.full || exception.pattern.starts_with('*')
            })
    }
}

/// Check block patterns against their own exceptions. When exporting
/// exceptions as positive -ALLOW rules, only DNS validity matters.
pub(super) fn matchable_wildcards<'a>(
    rules: &'a [Wildcard],
    excluded: Option<(&RuleSet, &WildcardExceptions)>,
    stop: &impl Fn() -> bool,
) -> Result<Option<Vec<&'a Wildcard>>, GeoError> {
    let mut live = vec![true; rules.len()];
    let mut pending = Vec::new();
    for (rule, keep) in rules.iter().zip(&mut live) {
        check_cancelled(stop)?;
        // A single concrete match proves the rule is usable. Failure here
        // proves nothing: '*' can also be empty or span label boundaries.
        let name = rule.pattern.replace('*', "x");
        if is_valid_dns_domain(&name)
            && excluded.is_none_or(|(domains, patterns)| {
                !domains.contains(true, name.as_bytes())
                    && !domains.covers_domain(name.as_bytes())
                    && !patterns.cover(true, &name)
            })
        {
            continue;
        }
        *keep = false;
        pending.push(rule.to_regex(HOSTNAME_CHARS));
    }
    if !pending.is_empty() {
        let (domains, exceptions) = excluded.unzip();
        let patterns: Vec<_> = exceptions
            .into_iter()
            .flat_map(|e| &e.rules)
            .map(|rule| rule.to_regex(HOSTNAME_CHARS))
            .collect();
        let Some(matches) =
            matchable_regexes(&pending, &patterns, domains.unwrap_or(&RuleSet::default()), stop)?
        else {
            return Ok(None);
        };
        for (slot, matched) in live.iter_mut().filter(|keep| !**keep).zip(matches) {
            *slot = matched;
        }
    }
    Ok(Some(rules.iter().zip(live).filter_map(|(rule, keep)| keep.then_some(rule)).collect()))
}

impl WildcardSet {
    pub(super) fn insert(&mut self, full: bool, pattern: &str) {
        self.0.insert(Wildcard { pattern: pattern.to_string(), full });
    }

    pub(super) fn contains(&self, full: bool, pattern: &str) -> bool {
        !self.0.is_empty() && self.0.contains(&Wildcard { pattern: pattern.to_string(), full })
    }

    pub(super) fn append(&mut self, mut other: WildcardSet) {
        self.0.append(&mut other.0);
    }

    pub(super) fn remove_all(&mut self, excluded: &WildcardSet) {
        self.0.retain(|wildcard| !excluded.0.contains(wildcard));
    }

    /// All patterns, or the reason why the matcher cannot take them.
    pub(super) fn into_compilable(self) -> Result<Vec<Wildcard>, String> {
        let count = self.0.len();
        if count > MAX_WILDCARDS {
            return Err(format!("{count} wildcards exceed the limit of {MAX_WILDCARDS}"));
        }
        RegexSet::new(self.0.iter().map(|wildcard| wildcard.to_regex(HOSTNAME_CHARS)))
            .map_err(|error| format!("{count} wildcards do not compile: {error}"))?;
        Ok(self.0.into_iter().collect())
    }

    pub(super) fn into_compilable_or_skip(self) -> Vec<Wildcard> {
        self.into_compilable().unwrap_or_else(|reason| {
            tracing::warn!("skipped AdGuard wildcard rules: {reason}");
            Vec::new()
        })
    }
}

/// `*` stands for any characters, dots included. A pattern without a `||` or
/// `|` anchor may describe a file name, so it has to end in a whole domain.
pub(super) fn is_valid_wildcard(pattern: &str, anchored_to_hostname: bool) -> bool {
    if !pattern.contains('*')
        || pattern.len() > MAX_DOMAIN_LEN
        || pattern.starts_with('.')
        || pattern.contains("..")
        // Neither match-all patterns nor addresses.
        || !pattern.bytes().any(|b| b.is_ascii_lowercase())
        || !pattern.bytes().all(|b| {
            matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*')
        })
    {
        return false;
    }
    if anchored_to_hostname {
        !pattern.ends_with(['.', '-'])
    } else {
        is_valid_dns_domain(suffix(pattern).trim_start_matches(['.', '-']))
    }
}

/// What every matched name ends with.
fn suffix(pattern: &str) -> &str {
    pattern.rsplit('*').next().unwrap_or_default()
}

/// The closest domain that holds every matched name, or a string without dots.
pub(super) fn parent_domain(pattern: &str) -> &str {
    suffix(pattern).split_once('.').map_or("", |(_, parent)| parent)
}

impl Wildcard {
    /// Whether `domain` or a name below it can match. `*` spans labels, so
    /// only the fixed suffix matters.
    pub(super) fn reaches(&self, domain: &[u8]) -> bool {
        let suffix = suffix(&self.pattern).as_bytes();
        domain.ends_with(suffix) || suffix.strip_prefix(b".") == Some(domain)
    }

    fn to_regex(&self, any_chars: &str) -> String {
        let (start, pattern) = if self.full {
            ("^", self.pattern.as_str())
        } else {
            match self.pattern.strip_prefix('*') {
                Some(rest) => ("", rest),
                None => ("(^|\\.)", self.pattern.as_str()),
            }
        };
        let body = pattern.replace('.', "\\.").replace('*', any_chars);
        format!("{start}{body}$")
    }

    pub(super) fn to_config(&self) -> GeoSiteFileConfig {
        GeoSiteFileConfig {
            match_type: DomainMatchType::Regex,
            value: self.to_regex(HOSTNAME_CHARS),
            attributes: HashSet::new(),
        }
    }

    pub(super) fn to_exception_config(&self) -> GeoSiteFileConfig {
        GeoSiteFileConfig {
            attributes: HashSet::from([GEO_SITE_EXCEPTION_ATTRIBUTE.to_string()]),
            ..self.to_config()
        }
    }
}
