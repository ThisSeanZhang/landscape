use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

/// Capacity threshold above which an empty interner drops its backing allocations.
pub(super) const INTERNER_RECLAIM_CAP: usize = 2_048;
/// Slot/table capacity threshold above which active post-spike interner compaction triggers.
pub(super) const INTERNER_SHRINK_THRESHOLD: usize = 4_096;
/// Maximum live distinct keys for active post-spike compaction to run.
pub(super) const INTERNER_COMPACT_LIVE_MAX: usize = 1_024;

#[inline]
pub(super) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Formats a canonical `IpAddr` into a stack UTF-8 byte buffer with zero heap allocations,
/// producing the exact same byte sequence as `clean_ip_string(&ip).as_bytes()`.
#[inline]
fn format_ip_stack(ip: IpAddr, buf: &mut [u8; 40]) -> &[u8] {
    let mut cursor = &mut buf[..];
    let _ = match ip {
        IpAddr::V4(v4) => cursor.write_fmt(format_args!("{v4}")),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => cursor.write_fmt(format_args!("{v4}")),
            None => cursor.write_fmt(format_args!("{v6}")),
        },
    };
    let written = 40 - cursor.len();
    &buf[..written]
}

#[inline]
pub(super) fn cmp_canonical_ip_lex(a: IpAddr, b: IpAddr) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let mut buf_a = [0u8; 40];
    let mut buf_b = [0u8; 40];
    format_ip_stack(a, &mut buf_a).cmp(format_ip_stack(b, &mut buf_b))
}

/// Per-instance randomly seeded SplitMix64 hasher for fixed-width `IpAddr` keys.
#[derive(Clone)]
struct RandomSeededBuildHasher {
    seed: u64,
}

impl Default for RandomSeededBuildHasher {
    fn default() -> Self {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u8(0);
        Self { seed: hasher.finish() }
    }
}

struct FastHasher(u64);

impl BuildHasher for RandomSeededBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(self.seed)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_ne_bytes(buf));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.write_u64(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.write_u64(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0 ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.write_u64(i as u64);
        self.write_u64((i >> 64) as u64);
    }
}

struct DomainSlot {
    name: Arc<str>,
    ref_count: u32,
}

/// Window-scoped reference-counted domain interner.
///
/// Evicted and compacted domains immediately return their IDs to `free_ids` and
/// remove their entries from `to_id`, guaranteeing bounded memory even under
/// random-subdomain floods.
pub(super) struct DomainInterner {
    empty_str: Arc<str>,
    to_id: HashMap<Arc<str>, u32>,
    entries: Vec<DomainSlot>,
    free_ids: Vec<u32>,
}

impl Default for DomainInterner {
    fn default() -> Self {
        Self {
            empty_str: Arc::from(""),
            to_id: HashMap::new(),
            entries: Vec::new(),
            free_ids: Vec::new(),
        }
    }
}

impl DomainInterner {
    /// Interns `domain` and increments its reference count by 1 (caller pin).
    #[inline]
    pub(super) fn pin_arc(&mut self, domain: &Arc<str>) -> u32 {
        if let Some(&id) = self.to_id.get(domain.as_ref()) {
            self.entries[id as usize].ref_count += 1;
            return id;
        }
        self.alloc_pinned(Arc::clone(domain))
    }

    /// Interns a `&str` (used by `&DnsMetric` ingestion) and increments its reference count by 1.
    pub(super) fn pin_str(&mut self, domain: &str) -> u32 {
        if let Some(&id) = self.to_id.get(domain) {
            self.entries[id as usize].ref_count += 1;
            return id;
        }
        self.alloc_pinned(Arc::from(domain))
    }

    pub(super) fn alloc_pinned(&mut self, arc: Arc<str>) -> u32 {
        let id = if let Some(free_id) = self.free_ids.pop() {
            self.entries[free_id as usize] = DomainSlot { name: Arc::clone(&arc), ref_count: 1 };
            free_id
        } else {
            let next = u32::try_from(self.entries.len()).expect("domain interner id overflow");
            self.entries.push(DomainSlot { name: Arc::clone(&arc), ref_count: 1 });
            next
        };
        self.to_id.insert(arc, id);
        id
    }

    #[inline]
    pub(super) fn inc_ref(&mut self, id: u32) {
        self.entries[id as usize].ref_count += 1;
    }

    #[inline]
    pub(super) fn dec_ref(&mut self, id: u32) {
        let slot = &mut self.entries[id as usize];
        debug_assert!(slot.ref_count > 0, "domain interner ref_count underflow");
        slot.ref_count -= 1;
        if slot.ref_count == 0 {
            let removed = std::mem::replace(&mut slot.name, Arc::clone(&self.empty_str));
            self.to_id.remove(removed.as_ref());
            self.free_ids.push(id);
        }
    }

    #[inline]
    pub(super) fn name(&self, id: u32) -> &str {
        &self.entries[id as usize].name
    }

    #[inline]
    pub(super) fn arc(&self, id: u32) -> &Arc<str> {
        &self.entries[id as usize].name
    }

    #[inline]
    pub(super) fn slot_len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(super) fn live_count(&self) -> usize {
        self.to_id.len()
    }

    #[inline]
    pub(super) fn allocated_capacity(&self) -> usize {
        self.entries.capacity().max(self.to_id.capacity()).max(self.free_ids.capacity())
    }

    /// Resets oversized backing tables when all window frames have expired.
    pub(super) fn reset_if_oversized(&mut self) -> bool {
        debug_assert_eq!(self.live_count(), 0);
        if self.allocated_capacity() > INTERNER_RECLAIM_CAP {
            *self = Self::default();
            true
        } else {
            false
        }
    }

    /// Returns true when a subsided high-cardinality spike left large sparse tables
    /// while current live cardinality is small enough to compact cheaply.
    #[inline]
    pub(super) fn needs_active_compaction(&self) -> bool {
        self.allocated_capacity() > INTERNER_SHRINK_THRESHOLD
            && self.live_count() <= INTERNER_COMPACT_LIVE_MAX
    }
}

struct ClientSlot {
    ip: IpAddr,
    ref_count: u32,
}

/// Window-scoped reference-counted canonical `IpAddr` interner.
#[derive(Default)]
pub(super) struct ClientInterner {
    to_id: HashMap<IpAddr, u32, RandomSeededBuildHasher>,
    entries: Vec<ClientSlot>,
    free_ids: Vec<u32>,
}

impl ClientInterner {
    #[inline]
    pub(super) fn pin_ip(&mut self, raw_ip: IpAddr) -> u32 {
        let ip = canonical_ip(raw_ip);
        if let Some(&id) = self.to_id.get(&ip) {
            self.entries[id as usize].ref_count += 1;
            return id;
        }
        self.alloc_pinned_canonical(ip)
    }

    pub(super) fn alloc_pinned_canonical(&mut self, ip: IpAddr) -> u32 {
        let id = if let Some(free_id) = self.free_ids.pop() {
            self.entries[free_id as usize] = ClientSlot { ip, ref_count: 1 };
            free_id
        } else {
            let next = u32::try_from(self.entries.len()).expect("client interner id overflow");
            self.entries.push(ClientSlot { ip, ref_count: 1 });
            next
        };
        self.to_id.insert(ip, id);
        id
    }

    #[inline]
    pub(super) fn inc_ref(&mut self, id: u32) {
        self.entries[id as usize].ref_count += 1;
    }

    #[inline]
    pub(super) fn dec_ref(&mut self, id: u32) {
        let slot = &mut self.entries[id as usize];
        debug_assert!(slot.ref_count > 0, "client interner ref_count underflow");
        slot.ref_count -= 1;
        if slot.ref_count == 0 {
            self.to_id.remove(&slot.ip);
            self.free_ids.push(id);
        }
    }

    #[inline]
    pub(super) fn ip(&self, id: u32) -> IpAddr {
        self.entries[id as usize].ip
    }

    #[inline]
    pub(super) fn slot_len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(super) fn live_count(&self) -> usize {
        self.to_id.len()
    }

    #[inline]
    pub(super) fn allocated_capacity(&self) -> usize {
        self.entries.capacity().max(self.to_id.capacity()).max(self.free_ids.capacity())
    }

    pub(super) fn reset_if_oversized(&mut self) -> bool {
        debug_assert_eq!(self.live_count(), 0);
        if self.allocated_capacity() > INTERNER_RECLAIM_CAP {
            *self = Self::default();
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn needs_active_compaction(&self) -> bool {
        self.allocated_capacity() > INTERNER_SHRINK_THRESHOLD
            && self.live_count() <= INTERNER_COMPACT_LIVE_MAX
    }
}
