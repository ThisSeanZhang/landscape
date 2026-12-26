//! Optional AdGuard /.../ rules. Preserve the original case of regex escapes.
use std::collections::{BTreeSet, HashMap, VecDeque};

use regex::{RegexBuilder, RegexSet};
use regex_automata::{
    Anchored, Input, MatchKind,
    dfa::{Automaton, StartKind, dense},
    nfa::thompson,
};
use regex_syntax::hir::{HirKind, Look};

use super::{
    GeoError, MAX_DOMAIN_LEN, RuleSet, check_cancelled, is_important, line_contains_badfilter,
    modifiers_are_dns_safe, set::Key,
};

const PATTERN_LIMIT: usize = 1024 * 1024;
const SET_LIMIT: usize = 10 * 1024 * 1024;
const VALIDATION_BATCH_SIZE: usize = 16;

#[derive(Default)]
struct Patterns {
    enabled: BTreeSet<(String, bool)>,
    disabled: BTreeSet<(String, bool)>,
    bytes: usize,
}

#[derive(Default)]
pub(super) struct RegexRules {
    blocks: Patterns,
    exceptions: Patterns,
}

pub(super) struct CompiledRegex {
    /// None means the set exceeded the budget, so retain its previous version.
    pub blocks: Option<Vec<String>>,
    pub exceptions: Option<Vec<String>>,
}

impl RegexRules {
    /// Returns true for regex lines, including unsupported ones.
    pub fn read(&mut self, line: &str) -> bool {
        let (patterns, line) = match line.strip_prefix("@@") {
            Some(line) => (&mut self.exceptions, line),
            None => (&mut self.blocks, line),
        };
        let Some(body) = line.strip_prefix('/') else {
            return false;
        };
        let Some((pattern, rest)) = body.rsplit_once('/') else {
            return true;
        };
        let rest = rest.to_ascii_lowercase();
        let modifiers = rest.strip_prefix('$');
        if !rest.is_empty() && !modifiers.is_some_and(|m| modifiers_are_dns_safe(m, true)) {
            return true;
        }
        if !pattern.contains('/') && !pattern.is_empty() && patterns.bytes <= SET_LIMIT {
            let target = if line_contains_badfilter(&rest) {
                &mut patterns.disabled
            } else {
                &mut patterns.enabled
            };
            if target.insert((pattern.to_string(), is_important(modifiers))) {
                patterns.bytes += pattern.len();
            }
        }
        true
    }

    pub fn compile(
        self,
        domains: &RuleSet,
        stop: &impl Fn() -> bool,
    ) -> Result<CompiledRegex, GeoError> {
        let exceptions = self.exceptions.compile(None, stop)?;
        let blocks = match &exceptions {
            Some(exceptions) => self.blocks.compile(Some((domains, exceptions)), stop)?,
            None => None,
        };
        Ok(CompiledRegex { blocks, exceptions })
    }
}

/// For each pattern, determine whether at least one normalized DNS name
/// matches it after all exceptions. Native regexes and wildcards share this
/// check because either type can be inverted, including through -ALLOW.
pub(super) fn matchable_regexes(
    rules: &[String],
    exceptions: &[String],
    domains: &RuleSet,
    stop: &impl Fn() -> bool,
) -> Result<Option<Vec<bool>>, GeoError> {
    if rules.is_empty() {
        return Ok(Some(Vec::new()));
    }

    // Each reverse step narrows a contiguous range of borrowed suffixes,
    // avoiding a regex per literal exception.
    let mut sorted: Vec<_> = domains.iter().collect();
    sorted.sort_unstable_by(|a, b| a.domain.iter().rev().cmp(b.domain.iter().rev()));
    let mut builder = dense::Builder::new();
    builder
        .configure(
            dense::Config::new()
                .start_kind(StartKind::Anchored)
                .match_kind(MatchKind::All)
                .unicode_word_boundary(true)
                .dfa_size_limit(Some(SET_LIMIT))
                .determinize_size_limit(Some(SET_LIMIT)),
        )
        .thompson(thompson::Config::new().reverse(true).nfa_size_limit(Some(SET_LIMIT)));
    let mut live = Vec::with_capacity(rules.len());
    // Many patterns with the same suffix make determinization expensive.
    // Check small batches against all exceptions, growing the batch with
    // the exceptions to bound the work spent recompiling them.
    for batch in rules.chunks(VALIDATION_BATCH_SIZE.max(exceptions.len())) {
        check_cancelled(stop)?;
        // Walk names from the TLD inwards. All patterns already end in '$'.
        // Consume the unmatched prefix as well so every matching pattern ID
        // is reported at the same point, even without a start anchor.
        let patterns: Vec<_> =
            batch.iter().chain(exceptions).map(|p| format!(r"\A.*{p}")).collect();
        let dfa = match builder.build_many(&patterns) {
            Ok(dfa) => dfa,
            Err(error) => {
                tracing::warn!(%error, "cannot establish AdGuard regex coverage within the key budget");
                return Ok(None);
            }
        };
        live.extend(matchable_patterns(&dfa, batch.len(), &sorted, stop)?);
    }
    Ok(Some(live))
}

fn matchable_patterns(
    dfa: &impl Automaton,
    rule_count: usize,
    domains: &[Key<'_>],
    stop: &impl Fn() -> bool,
) -> Result<Vec<bool>, GeoError> {
    let start = dfa
        .start_state_reverse(&Input::new("").anchored(Anchored::Yes))
        .expect("anchored ASCII input");
    let mut seen = HashMap::new();
    let mut queue = VecDeque::from([(start, 0, 0, false, domains)]);
    let mut live = vec![false; rule_count];
    let mut remaining = rule_count;
    while let Some((state, len, label_len, hyphen, suffixes)) = queue.pop_front() {
        check_cancelled(stop)?;
        let (here, longer) = suffixes.split_at(suffixes.partition_point(|k| k.domain.len() == len));
        let end = dfa.next_eoi_state(state);
        if label_len != 0 && !hyphen && here.is_empty() && dfa.is_match_state(end) {
            // Patterns after the rules are regex exceptions. One matching
            // exception is enough to disqualify this name for every rule.
            let ids = (0..dfa.match_len(end)).map(|i| dfa.match_pattern(end, i).as_usize());
            if ids.clone().all(|id| id < rule_count) {
                for id in ids {
                    if !live[id] {
                        live[id] = true;
                        remaining -= 1;
                    }
                }
                if remaining == 0 {
                    break;
                }
            }
        }
        if len == MAX_DOMAIN_LEN {
            continue;
        }
        for &byte in b"abcdefghijklmnopqrstuvwxyz0123456789_.-" {
            let next = dfa.next_state(state, byte);
            if dfa.is_dead_state(next) {
                continue;
            }
            let label = match byte {
                b'.' if label_len == 0 || hyphen || here.iter().any(|k| !k.full) => continue,
                b'.' => 0,
                b'-' if label_len == 0 => continue,
                _ if label_len == 63 => continue,
                _ => label_len + 1,
            };
            let candidates = extending_suffixes(longer, len, byte);
            if candidates.is_empty() {
                // BFS reaches shorter names first. With no literal suffix
                // left, a shorter current label permits every continuation
                // of a longer one in the same state.
                let shortest = seen.entry((next, label == 0, byte == b'-')).or_insert(usize::MAX);
                if *shortest <= label {
                    continue;
                }
                *shortest = label;
            }
            queue.push_back((next, len + 1, label, byte == b'-', candidates));
        }
    }
    Ok(live)
}

fn extending_suffixes<'a>(keys: &'a [Key<'a>], len: usize, byte: u8) -> &'a [Key<'a>] {
    let next = |key: &Key| key.domain[key.domain.len() - len - 1];
    let start = keys.partition_point(|k| next(k) < byte);
    let end = keys.partition_point(|k| next(k) <= byte);
    &keys[start..end]
}

impl Patterns {
    fn compile(
        self,
        excluded: Option<(&RuleSet, &[String])>,
        stop: &impl Fn() -> bool,
    ) -> Result<Option<Vec<String>>, GeoError> {
        let exception = excluded.is_none();
        let (domains, regexes) = excluded.unzip();
        if self.bytes > SET_LIMIT {
            tracing::warn!(exception, "AdGuard regex input exceeds the key budget");
            return Ok(None);
        }
        let mut rules = BTreeSet::new();
        for (pattern, _) in self.enabled.difference(&self.disabled) {
            check_cancelled(stop)?;
            // Bound syntax parsing as well as compilation. Leave space for
            // the case-insensitive group and end anchor in the snapshot.
            if pattern.len() > PATTERN_LIMIT - 6 {
                tracing::warn!(exception, "AdGuard regex text exceeds the pattern budget");
                if exception {
                    return Ok(None);
                }
                continue;
            }
            let Some(pattern) = hostname_regex(pattern, domains) else {
                continue;
            };
            match RegexBuilder::new(&pattern).size_limit(PATTERN_LIMIT).build() {
                Ok(_) => {
                    rules.insert(pattern);
                }
                Err(error) => {
                    tracing::warn!(%error, exception, "rejected AdGuard hostname regex");
                    if exception {
                        return Ok(None);
                    }
                }
            }
        }
        check_cancelled(stop)?;
        if let Err(error) = RegexSet::new(&rules) {
            tracing::warn!(%error, exception, "AdGuard regex key exceeds the matcher budget");
            return Ok(None);
        }
        let regexes = regexes.unwrap_or_default();
        let rules: Vec<_> =
            rules.into_iter().filter(|p| regexes.binary_search(p).is_err()).collect();
        let live =
            matchable_regexes(&rules, regexes, domains.unwrap_or(&RuleSet::default()), stop)?;
        Ok(live.map(|live| {
            rules.into_iter().zip(live).filter_map(|(rule, keep)| keep.then_some(rule)).collect()
        }))
    }
}

/// Require a literal DNS suffix on every alternative, and at least one
/// non-optional character before it. A textual ends_with check alone would
/// admit e.g. "ads|example\.com" and a bare ".*\.com".
fn hostname_regex(pattern: &str, excluded: Option<&RuleSet>) -> Option<String> {
    let body = pattern.strip_suffix('$').unwrap_or(pattern);
    let (_, tld) = body.rsplit_once(r"\.")?;
    if !(2..=63).contains(&tld.len())
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || !body.is_ascii()
        || body.contains(['/', '#', '@'])
        || body.contains("https?:")
    {
        return None;
    }
    let hir = regex_syntax::parse(body).ok()?;
    let tail = match hir.kind() {
        HirKind::Concat(parts) => parts.last()?.kind(),
        kind => kind,
    };
    let HirKind::Literal(literal) = tail else { return None };
    let suffix = format!(".{tld}");
    if !literal.0.ends_with(suffix.as_bytes()) || hir.properties().minimum_len()? <= suffix.len() {
        return None;
    }
    // An entirely excluded set must not become a match-all when inverted.
    // The first label of a literal tail can be part of a longer label.
    if let Some(excluded) = excluded.filter(|set| !set.is_empty()) {
        let tail = literal.0.to_ascii_lowercase();
        let dot = tail.iter().position(|b| *b == b'.')?;
        let exact = matches!(hir.kind(), HirKind::Concat(parts)
            if parts.len() == 2 && matches!(parts[0].kind(), HirKind::Look(Look::Start)));
        if excluded.covers_domain(&tail[dot + 1..])
            || (exact && (excluded.covers_domain(&tail) || excluded.contains(true, &tail)))
        {
            return None;
        }
    }
    Some(format!("(?i:{body})$"))
}
