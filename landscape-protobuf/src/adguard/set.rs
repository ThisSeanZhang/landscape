//! Compact insertion-ordered set for the two kinds of DNS rules emitted by AdGuard.
//!
//! The stream hands ownership of each String to the caller, so we still need
//! the exact bytes for deduplication and exception lookups. Store
//! `[length, kind, domain]` records in pages, with one offset per hash slot.
//! Pages avoid both a heap allocation per domain and reallocating the entire
//! list of names as the set grows.

use std::{
    collections::HashSet,
    fmt,
    hash::{BuildHasher, RandomState},
};

use landscape_common::domain::geo::GEO_SITE_EXCEPTION_ATTRIBUTE;

use super::{
    AdguardNegativeRules, DomainMatchType, GeoError, GeoSiteFileConfig, check_cancelled,
    wildcard::Wildcard,
};

const PAGE_SIZE: usize = 32 * 1024;
const EMPTY: usize = usize::MAX;

#[derive(Default)]
pub(super) struct RuleSet {
    pages: Vec<Vec<u8>>,
    slots: Vec<usize>,
    hash: RandomState,
    len: usize,
    has_domain: bool,
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet").field("len", &self.len).finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Key<'a> {
    pub(super) full: bool,
    pub(super) domain: &'a [u8],
}

impl<'a> Key<'a> {
    fn read(bytes: &'a [u8]) -> Self {
        Self {
            full: bytes[1] != 0,
            domain: &bytes[2..2 + usize::from(bytes[0])],
        }
    }

    fn size(self) -> usize {
        2 + self.domain.len()
    }

    pub(super) fn into_config(self) -> GeoSiteFileConfig {
        GeoSiteFileConfig {
            match_type: if self.full { DomainMatchType::Full } else { DomainMatchType::Domain },
            value: String::from_utf8(self.domain.to_vec()).expect("validated ASCII domain"),
            attributes: HashSet::new(),
        }
    }

    pub(super) fn into_exception_config(self) -> GeoSiteFileConfig {
        GeoSiteFileConfig {
            match_type: if self.full { DomainMatchType::Full } else { DomainMatchType::Domain },
            value: String::from_utf8(self.domain.to_vec()).expect("validated ASCII domain"),
            attributes: HashSet::from([GEO_SITE_EXCEPTION_ATTRIBUTE.to_string()]),
        }
    }
}

fn page_keys(page: &[u8]) -> impl Iterator<Item = (usize, Key<'_>)> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos == page.len() {
            return None;
        }
        let offset = pos;
        let key = Key::read(&page[offset..]);
        pos += key.size();
        Some((offset, key))
    })
}

impl RuleSet {
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn contains(&self, full: bool, domain: &[u8]) -> bool {
        if self.slots.is_empty() {
            return false;
        }
        let key = Key { full, domain };
        let mask = self.slots.len() - 1;
        let mut slot = self.hash.hash_one(key) as usize & mask;
        while self.slots[slot] != EMPTY {
            let offset = self.slots[slot];
            let page = &self.pages[offset / PAGE_SIZE];
            if Key::read(&page[offset % PAGE_SIZE..]) == key {
                return true;
            }
            slot = (slot + 1) & mask;
        }
        false
    }

    /// Whether this set contains a `Domain` rule for `domain` or one of its parents.
    pub(super) fn covers_domain(&self, mut domain: &[u8]) -> bool {
        if !self.has_domain {
            return false;
        }
        loop {
            if self.contains(false, domain) {
                return true;
            }
            let Some(dot) = domain.iter().position(|&b| b == b'.') else {
                return false;
            };
            domain = &domain[dot + 1..];
            // Valid DNS domains always contain at least one dot, so a bare TLD
            // label can never be present in the set.
            if !domain.contains(&b'.') {
                return false;
            }
        }
    }

    pub(super) fn insert(&mut self, full: bool, domain: &[u8]) {
        let key = Key { full, domain };
        if self.len >= self.slots.len() * 3 / 4 {
            self.grow();
        }

        // No removals: the first empty slot terminates a linear probe.
        let mask = self.slots.len() - 1;
        let mut slot = self.hash.hash_one(key) as usize & mask;
        while self.slots[slot] != EMPTY {
            let offset = self.slots[slot];
            let page = &self.pages[offset / PAGE_SIZE];
            if Key::read(&page[offset % PAGE_SIZE..]) == key {
                return;
            }
            slot = (slot + 1) & mask;
        }

        if self.pages.last().is_none_or(|page| page.len() + key.size() > PAGE_SIZE) {
            let capacity = if self.pages.is_empty() { 256 } else { PAGE_SIZE };
            self.pages.push(Vec::with_capacity(capacity));
        }
        let base = (self.pages.len() - 1) * PAGE_SIZE;
        let page = self.pages.last_mut().unwrap();
        self.slots[slot] = base + page.len();
        debug_assert!(domain.len() <= super::MAX_DOMAIN_LEN);
        page.extend_from_slice(&[domain.len() as u8, u8::from(full)]);
        page.extend_from_slice(key.domain);
        self.len += 1;
        self.has_domain |= !full;
    }

    fn grow(&mut self) {
        // Rebuild in insertion order, reading the keys sequentially. We can
        // drop the old table before allocating the new one.
        let size = (self.slots.len() * 2).max(16);
        drop(std::mem::take(&mut self.slots));
        self.slots = vec![EMPTY; size];
        for (index, page) in self.pages.iter().enumerate() {
            for (pos, key) in page_keys(page) {
                let mut slot = self.hash.hash_one(key) as usize & (size - 1);
                while self.slots[slot] != EMPTY {
                    slot = (slot + 1) & (size - 1);
                }
                self.slots[slot] = index * PAGE_SIZE + pos;
            }
        }
    }

    /// Iterate keys in insertion order.
    pub(super) fn iter(&self) -> impl Iterator<Item = Key<'_>> {
        self.pages.iter().flat_map(|page| page_keys(page).map(|(_, key)| key))
    }

    /// Return a new set retaining entries not present in `excluded`, in insertion order.
    pub(super) fn without(&self, excluded: &RuleSet) -> RuleSet {
        let mut filtered = RuleSet::default();
        for key in self.iter() {
            if !excluded.contains(key.full, key.domain) {
                filtered.insert(key.full, key.domain);
            }
        }
        filtered
    }

    /// The insertion log doubles as the queue for multi-domain hosts lines.
    pub(super) fn next_key(&self, offset: &mut usize) -> Option<Key<'_>> {
        let mut page = self.pages.get(*offset / PAGE_SIZE)?;
        if *offset % PAGE_SIZE == page.len() {
            page = self.pages.get(*offset / PAGE_SIZE + 1)?;
            *offset = (*offset / PAGE_SIZE + 1) * PAGE_SIZE;
        }
        let key = Key::read(&page[*offset % PAGE_SIZE..]);
        *offset += key.size();
        Some(key)
    }

    /// The buffered API knows the exact result size now. Collect partial
    /// exceptions while `self.slots` is still intact, then free the hash table
    /// before releasing each page into the output `Vec`.
    pub(super) fn into_rules_with_exceptions(
        self,
        wildcards: &[Wildcard],
        negative_rules: &AdguardNegativeRules,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<Vec<GeoSiteFileConfig>, GeoError> {
        let exceptions = &negative_rules.exceptions;
        let mut partial_offsets = Vec::new();
        if !exceptions.is_empty() && (self.has_domain || !wildcards.is_empty()) {
            for (page_index, page) in exceptions.pages.iter().enumerate() {
                for (pos, key) in page_keys(page) {
                    check_cancelled(should_stop)?;
                    if self.covers_domain(key.domain)
                        || wildcards.iter().any(|wildcard| wildcard.reaches(key.domain))
                    {
                        partial_offsets.push(page_index * PAGE_SIZE + pos);
                    }
                }
            }
        }

        drop(self.slots);
        let mut rules = Vec::with_capacity(self.len + wildcards.len() + partial_offsets.len());
        for page in self.pages {
            check_cancelled(should_stop)?;
            rules.extend(page_keys(&page).map(|(_, key)| key.into_config()));
        }
        rules.extend(wildcards.iter().map(Wildcard::to_config));
        let has_rules = !rules.is_empty();
        for offset in partial_offsets {
            check_cancelled(should_stop)?;
            let page = &exceptions.pages[offset / PAGE_SIZE];
            rules.push(Key::read(&page[offset % PAGE_SIZE..]).into_exception_config());
        }
        if has_rules {
            let exceptions = &negative_rules.wildcard_exceptions;
            rules.extend(exceptions.iter().map(Wildcard::to_exception_config));
        }
        Ok(rules)
    }
}
