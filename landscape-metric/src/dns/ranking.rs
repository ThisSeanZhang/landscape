use std::cmp::Ordering;

use super::interner::{ClientInterner, DomainInterner, cmp_canonical_ip_lex};

// Bound distinct ranking candidates per dimension, flow and minute. Compact in batches
// so a stream of unique names does not trigger a selection partition on every event.
pub(super) const RANK_CANDIDATES: usize = 256;
const MAX_MAP_ENTRIES: usize = 2 * RANK_CANDIDATES + 1;
pub(super) const LINEAR_SCAN_MAX: usize = 8;

#[inline]
pub(super) fn mix_u32(mut x: u32) -> usize {
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    (x ^ (x >> 16)) as usize
}

pub(super) trait MapEntry: Copy {
    fn id(self) -> u32;
    fn set_id(&mut self, id: u32);
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CountEntry {
    pub(super) id: u32,
    pub(super) count: u32,
}

impl MapEntry for CountEntry {
    #[inline]
    fn id(self) -> u32 {
        self.id
    }

    #[inline]
    fn set_id(&mut self, id: u32) {
        self.id = id;
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SlowEntry {
    pub(super) sum_ms: u64,
    pub(super) id: u32,
    pub(super) count: u32,
}

impl MapEntry for SlowEntry {
    #[inline]
    fn id(self) -> u32 {
        self.id
    }

    #[inline]
    fn set_id(&mut self, id: u32) {
        self.id = id;
    }
}

/// Compact open-addressed table backed by a dense `Vec<E>` capped at `2 * RANK_CANDIDATES + 1`
/// entries and a `u16` index table (`0` = empty, `idx + 1` = entry slot).
pub(super) struct CompactIdMap<E> {
    entries: Vec<E>,
    slots: Vec<u16>,
}

impl<E: MapEntry> Default for CompactIdMap<E> {
    fn default() -> Self {
        Self { entries: Vec::new(), slots: Vec::new() }
    }
}

impl<E: MapEntry> CompactIdMap<E> {
    #[inline]
    pub(super) fn entries(&self) -> &[E] {
        &self.entries
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(super) fn upsert(
        &mut self,
        id: u32,
        new_entry: impl FnOnce(u32) -> E,
        update_entry: impl FnOnce(&mut E),
        mut on_insert: impl FnMut(u32),
        mut on_evict: impl FnMut(u32),
        cmp_compact: impl Fn(&E, &E) -> Ordering,
    ) {
        if self.slots.is_empty() {
            for entry in &mut self.entries {
                if entry.id() == id {
                    update_entry(entry);
                    return;
                }
            }
            on_insert(id);
            self.entries.push(new_entry(id));
            if self.entries.len() > LINEAR_SCAN_MAX {
                self.slots.resize(32, 0);
                self.rebuild_slots();
            }
            return;
        }

        let mask = self.slots.len() - 1;
        let mut slot = mix_u32(id) & mask;
        loop {
            let raw = self.slots[slot];
            if raw == 0 {
                break;
            }
            let entry = &mut self.entries[(raw - 1) as usize];
            if entry.id() == id {
                update_entry(entry);
                return;
            }
            slot = (slot + 1) & mask;
        }

        // Cap Vec capacity tightly at MAX_MAP_ENTRIES (513) instead of standard doubling to 1024.
        if self.entries.len() == self.entries.capacity() && self.entries.len() >= RANK_CANDIDATES {
            let needed = MAX_MAP_ENTRIES.saturating_sub(self.entries.len());
            if needed > 0 {
                self.entries.reserve_exact(needed);
            }
        }

        let idx = self.entries.len();
        on_insert(id);
        self.entries.push(new_entry(id));
        self.slots[slot] = (idx + 1) as u16;

        if self.entries.len() > 2 * RANK_CANDIDATES {
            self.entries.select_nth_unstable_by(RANK_CANDIDATES, cmp_compact);
            for evicted in &self.entries[RANK_CANDIDATES..] {
                on_evict(evicted.id());
            }
            self.entries.truncate(RANK_CANDIDATES);
            self.rebuild_slots();
        } else if self.entries.len() * 2 > self.slots.len() {
            let next_slots = (self.slots.len() * 2).min(1024);
            if next_slots > self.slots.len() {
                self.slots.resize(next_slots, 0);
                self.rebuild_slots();
            }
        }
    }

    pub(super) fn remap_ids(&mut self, mut map_id: impl FnMut(u32) -> u32) {
        for entry in &mut self.entries {
            let next_id = map_id(entry.id());
            entry.set_id(next_id);
        }
        if !self.slots.is_empty() {
            self.rebuild_slots();
        }
    }

    fn rebuild_slots(&mut self) {
        self.slots.fill(0);
        let mask = self.slots.len() - 1;
        for (idx, entry) in self.entries.iter().enumerate() {
            let mut slot = mix_u32(entry.id()) & mask;
            while self.slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            self.slots[slot] = (idx + 1) as u16;
        }
    }
}

#[inline]
pub(super) fn cmp_domain_counts(
    domains: &DomainInterner,
    a: &CountEntry,
    b: &CountEntry,
) -> Ordering {
    b.count.cmp(&a.count).then_with(|| domains.name(a.id).cmp(domains.name(b.id)))
}

#[inline]
pub(super) fn cmp_client_counts(
    clients: &ClientInterner,
    a: &CountEntry,
    b: &CountEntry,
) -> Ordering {
    b.count.cmp(&a.count).then_with(|| cmp_canonical_ip_lex(clients.ip(a.id), clients.ip(b.id)))
}

/// Compares slow-domain candidates during per-minute compaction:
/// 1. `count >= 3` tier first (protects dashboard `HAVING count > 2` candidates from being
///    crowded out by single-shot outlier scans),
/// 2. Exact rational average `sum_ms / count` descending (via `u128` cross-multiplication,
///    avoiding integer-division truncation),
/// 3. Sample `count` descending (matching baseline `(eligible, avg, count)` so multi-hit
///    sub-threshold domains survive compaction to accumulate across minutes),
/// 4. Domain name ascending for deterministic tie-breaking.
#[inline]
pub(super) fn cmp_slow_entries(domains: &DomainInterner, a: &SlowEntry, b: &SlowEntry) -> Ordering {
    let a_eligible = a.count >= 3;
    let b_eligible = b.count >= 3;
    b_eligible
        .cmp(&a_eligible)
        .then_with(|| {
            let lhs = u128::from(b.sum_ms) * u128::from(a.count);
            let rhs = u128::from(a.sum_ms) * u128::from(b.count);
            lhs.cmp(&rhs)
        })
        .then_with(|| b.count.cmp(&a.count))
        .then_with(|| domains.name(a.id).cmp(domains.name(b.id)))
}
