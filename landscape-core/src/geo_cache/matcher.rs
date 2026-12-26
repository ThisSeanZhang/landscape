use std::{
    borrow::Cow,
    hash::{BuildHasher, Hasher},
};

use ahash::{AHashMap, RandomState};
use aho_corasick::AhoCorasick;
use landscape_common::domain::dns::domain::{normalize_domain_string, normalize_domain_text};
use landscape_common::domain::dns::rule::{DomainConfig, DomainMatchType};
use regex::{Regex, RegexSet};

/// A single immutable set for Full and Domain rules. Each occupied slot
/// stores a byte offset into a shared arena, the length and one suffix bit.
/// Zero is vacant. Comparing the bytes is mandatory even on a hash hit.
///
/// The common case needs no per-name allocation. Unusually long names or
/// names beyond the compact offset range use a regular map with identical
/// semantics. Empty names can only match an exact, empty query.
#[derive(Debug, Default)]
struct NameIndex {
    slots: Vec<u32>,
    bytes: Vec<u8>,
    hash: RandomState,
    overflow: Option<Box<AHashMap<String, bool>>>,
    min_suffix: usize,
    max_suffix: usize,
    empty: bool,
    exact_lengths: u64,
    suffix_lengths: u64,
    endings: u64,
}

const OFFSET_BITS: u32 = 24;
const OFFSET_MASK: u32 = (1 << OFFSET_BITS) - 1;
const DOMAIN: u32 = 1 << 31;
const MAX_LEN: usize = 127;

// A collision in either mask just causes another table probe.
#[inline]
fn bit(value: usize) -> u64 {
    1u64.wrapping_shl(value as u32)
}

impl NameIndex {
    fn with_capacity(count: usize, bytes: usize) -> Self {
        // Keep at least one vacant slot. Multiply-high bucket selection
        // avoids rounding the table up to the next power of two.
        Self {
            slots: vec![0; count + count.div_ceil(2)],
            bytes: Vec::with_capacity(bytes.min(OFFSET_MASK as usize + MAX_LEN)),
            min_suffix: usize::MAX,
            ..Self::default()
        }
    }

    /// Linear probing ends at either a byte-exact hit or the first
    /// vacant slot. The builder reserves room for every input rule.
    #[inline]
    fn find(&self, name: &[u8]) -> usize {
        let mut hasher = self.hash.build_hasher();
        hasher.write(name);
        let hash = hasher.finish() as u32;
        let mut i = ((u64::from(hash) * self.slots.len() as u64) >> 32) as usize;
        loop {
            let slot = self.slots[i];
            if slot == 0 {
                return i;
            }
            let start = (slot & OFFSET_MASK) as usize;
            if ((slot & !DOMAIN) >> OFFSET_BITS) as usize == name.len()
                && &self.bytes[start..start + name.len()] == name
            {
                return i;
            }
            i = if i + 1 == self.slots.len() { 0 } else { i + 1 };
        }
    }

    fn insert(&mut self, name: &str, domain: bool) {
        let Some(&last) = name.as_bytes().last() else {
            self.empty = true;
            return;
        };
        self.endings |= bit(last as usize);
        self.exact_lengths |= bit(name.len());
        if domain {
            self.suffix_lengths |= bit(name.len());
            self.min_suffix = self.min_suffix.min(name.len());
            self.max_suffix = self.max_suffix.max(name.len());
        }
        if name.len() > MAX_LEN || self.bytes.len() > OFFSET_MASK as usize {
            let overflow = self.overflow.get_or_insert_with(Default::default);
            *overflow.entry(name.to_owned()).or_default() |= domain;
            return;
        }

        let i = self.find(name.as_bytes());
        if self.slots[i] == 0 {
            self.slots[i] = self.bytes.len() as u32 | ((name.len() as u32) << OFFSET_BITS);
            self.bytes.extend_from_slice(name.as_bytes());
        }
        if domain {
            self.slots[i] |= DOMAIN;
        }
    }

    fn compact(&mut self) {
        self.bytes.shrink_to_fit();
        // A duplicate-heavy list can be much smaller than the input. Only
        // pay for rehashing when at least half the slots can be released.
        let used = self.slots.iter().filter(|&&slot| slot != 0).count();
        if used * 3 <= self.slots.len() {
            let old = std::mem::replace(&mut self.slots, vec![0; used + used.div_ceil(2)]);
            for slot in old.into_iter().filter(|slot| *slot != 0) {
                let start = (slot & OFFSET_MASK) as usize;
                let len = ((slot & !DOMAIN) >> OFFSET_BITS) as usize;
                let i = self.find(&self.bytes[start..start + len]);
                self.slots[i] = slot;
            }
        }
    }

    #[inline]
    fn contains(&self, name: &str, suffix: bool) -> bool {
        if name.len() <= MAX_LEN && !self.slots.is_empty() {
            let slot = self.slots[self.find(name.as_bytes())];
            if slot != 0 && (!suffix || slot & DOMAIN != 0) {
                return true;
            }
        }
        self.overflow
            .as_ref()
            .and_then(|map| map.get(name))
            .is_some_and(|domain| !suffix || *domain)
    }

    #[inline]
    fn is_match(&self, name: &str) -> bool {
        let Some(&last) = name.as_bytes().last() else {
            return self.empty;
        };
        if self.endings & bit(last as usize) == 0 {
            return false;
        }
        if self.exact_lengths & bit(name.len()) != 0 && self.contains(name, false) {
            return true;
        }
        // A Full rule can never match at a label boundary. Bound work on
        // deep names by the range of suffix lengths actually present.
        let end = self.max_suffix.min(name.len() - 1);
        for len in self.min_suffix..=end {
            let start = name.len() - len;
            if name.as_bytes()[start - 1] == b'.'
                && self.suffix_lengths & bit(len) != 0
                && self.contains(&name[start..], true)
            {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Default)]
pub struct DomainMatcher {
    names: NameIndex,
    keyword_ac: Option<AhoCorasick>,
    regex_set: Option<RegexSet>,
    /// Names matched here are never matched by the rules above.
    exceptions: Option<Box<DomainMatcher>>,
    /// A separately selectable AdGuard pattern group may also narrow its
    /// siblings. Keep this separate from ordinary key-local exceptions.
    shared_exceptions: Option<Box<DomainMatcher>>,
}

/// Both manual rules and borrowed SQLite batches feed this builder. Only
/// Plain and Regex patterns need to survive until automaton compilation.
pub(super) struct MatcherBuilder {
    names: NameIndex,
    keywords: Vec<String>,
    patterns: Vec<String>,
    skipped: usize,
}

// Manual rules can use each part independently. GeoSite publishes only a
// complete build, so keep both errors until the caller chooses how to proceed.
struct CompiledParts {
    names: NameIndex,
    keyword_ac: Result<Option<AhoCorasick>, aho_corasick::BuildError>,
    regex_set: Result<Option<RegexSet>, regex::Error>,
}

impl MatcherBuilder {
    /// `count` is an upper bound on the number of Domain and Full rules.
    pub(super) fn new(count: usize, bytes: usize) -> Self {
        Self {
            names: NameIndex::with_capacity(count, bytes),
            keywords: Vec::new(),
            patterns: Vec::new(),
            skipped: 0,
        }
    }

    pub(super) fn push(&mut self, kind: &DomainMatchType, value: Cow<'_, str>) {
        match kind {
            DomainMatchType::Plain => {
                let keyword = normalize_domain_string(value.into_owned());
                if !keyword.is_empty() {
                    self.keywords.push(keyword);
                }
            }
            DomainMatchType::Regex => {
                if !value.is_empty() {
                    self.patterns.push(value.into_owned());
                }
            }
            DomainMatchType::Domain if !value.is_ascii() => self.skipped += 1,
            DomainMatchType::Domain | DomainMatchType::Full => {
                let name = match value {
                    Cow::Borrowed(name) => normalize_domain_text(name),
                    Cow::Owned(name) => Cow::Owned(normalize_domain_string(name)),
                };
                self.names.insert(&name, *kind == DomainMatchType::Domain);
            }
        }
    }

    fn compile(mut self) -> CompiledParts {
        if self.skipped != 0 {
            tracing::warn!(count = self.skipped, "skipped non-ascii domain rules");
        }
        self.names.compact();
        self.keywords.sort_unstable();
        self.keywords.dedup();
        self.patterns.sort_unstable();
        self.patterns.dedup();
        CompiledParts {
            names: self.names,
            keyword_ac: (!self.keywords.is_empty())
                .then(|| AhoCorasick::new(self.keywords))
                .transpose(),
            regex_set: compile_patterns(self.patterns),
        }
    }

    /// A failed GeoSite compilation must leave the previous matcher and hash intact.
    pub(super) fn finish(self) -> Result<Option<DomainMatcher>, String> {
        let parts = self.compile();
        let matcher = DomainMatcher {
            names: parts.names,
            keyword_ac: parts
                .keyword_ac
                .map_err(|error| format!("failed to build keyword automaton: {error}"))?,
            regex_set: parts
                .regex_set
                .map_err(|error| format!("failed to build regex set: {error}"))?,
            exceptions: None,
            shared_exceptions: None,
        };
        // An empty exclusion set would turn an inverse GeoKey into a wildcard.
        Ok((!matcher.is_empty()).then_some(matcher))
    }
}

impl DomainMatcher {
    /// Build manual rules independently so a failed automaton cannot discard
    /// valid matches from other rule types.
    pub fn new(domains_config: Vec<DomainConfig>) -> Self {
        let mut count = 0;
        let mut bytes = 0;
        for rule in &domains_config {
            if matches!(rule.match_type, DomainMatchType::Domain | DomainMatchType::Full) {
                count += 1;
                bytes += rule.value.len();
            }
        }
        let mut builder = MatcherBuilder::new(count, bytes);
        for rule in domains_config {
            builder.push(&rule.match_type, Cow::Owned(rule.value));
        }
        let parts = builder.compile();
        Self {
            names: parts.names,
            keyword_ac: parts.keyword_ac.unwrap_or_else(|error| {
                tracing::error!(%error, "failed to build manual DNS keyword automaton");
                None
            }),
            regex_set: parts.regex_set.unwrap_or_else(|error| {
                tracing::error!(%error, "failed to build manual DNS regex set");
                None
            }),
            exceptions: None,
            shared_exceptions: None,
        }
    }

    pub(super) fn with_exceptions(
        mut self,
        exceptions: Option<DomainMatcher>,
        shared: Option<DomainMatcher>,
    ) -> Self {
        self.exceptions = exceptions.map(Box::new);
        self.shared_exceptions = shared.map(Box::new);
        self
    }

    pub fn shared_exceptions(&self) -> Option<&DomainMatcher> {
        self.shared_exceptions.as_deref()
    }

    /// True when no effective rules survived normalization and compilation.
    pub fn is_empty(&self) -> bool {
        // Every non-empty name sets an ending bit, including overflow names.
        self.names.endings == 0 && self.keyword_ac.is_none() && self.regex_set.is_none()
    }

    /// Match an already normalized name (lowercase, no trailing dot).
    /// Only borrow suffixes at label boundaries. No reversed names or
    /// per-query collections are needed.
    pub fn is_match_normalized(&self, normalized: &str) -> bool {
        (self.names.is_match(normalized)
            || self.keyword_ac.as_ref().is_some_and(|ac| ac.is_match(normalized))
            || self.regex_set.as_ref().is_some_and(|set| set.is_match(normalized)))
            && !self.exceptions.as_ref().is_some_and(|rules| rules.is_match_normalized(normalized))
            && !self
                .shared_exceptions
                .as_ref()
                .is_some_and(|rules| rules.is_match_normalized(normalized))
    }
}

fn compile_patterns(mut patterns: Vec<String>) -> Result<Option<RegexSet>, regex::Error> {
    if patterns.is_empty() {
        return Ok(None);
    }
    // Compile valid input just once. Only syntax errors justify discarding
    // individual patterns. Report a size limit for the set as a whole.
    match RegexSet::new(&patterns) {
        Err(regex::Error::Syntax(_)) => {
            patterns.retain(|p| !matches!(Regex::new(p), Err(regex::Error::Syntax(_))));
            if patterns.is_empty() {
                return Ok(None);
            }
            RegexSet::new(patterns).map(Some)
        }
        result => result.map(Some),
    }
}
