//! Queue model, command synthesis, and transition planning for WAN shapers.

use std::collections::{BTreeMap, HashSet};

use landscape_common::domain::wan::link::{WanLinkKind, WanLinkVlanConfig};
use landscape_common::domain::wan::shaper::DiffservMode;
use serde::{Deserialize, Serialize};

/// Root HTB qdisc handle.
pub(crate) const ROOT: &str = "1:";
/// Leaf cake handles start here so they never collide with the root `1:`.
pub(crate) const LEAF_HANDLE_BASE: u16 = 0x100;
/// Legacy pre-reconciler default minor used to detect unmanaged old trees.
pub(crate) const LEGACY_DEFAULT_MINOR: u16 = 0xfff;
/// Max CAKE MPU accepted by `iproute2` `q_cake.c`.
pub(crate) const CAKE_MAX_MPU: u16 = 256;
/// Min/max CAKE overhead accepted by `iproute2` `q_cake.c`.
pub(crate) const CAKE_MIN_OVERHEAD: i32 = -64;
pub(crate) const CAKE_MAX_OVERHEAD: i32 = 256;

/// One link's shaper parameters (already resolved from config + WAN link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkShaperSpec {
    /// WAN link chain id; also the `skb->mark` value and classid minor.
    pub chain_id: u16,
    /// Leaf cake bandwidth in kbps.
    pub egress_kbps: u32,
    /// Per-packet overhead in bytes (signed, like CAKE's `s16`).
    pub overhead: i32,
    /// Minimum packet size in bytes.
    pub mpu: u16,
    pub diffserv: DiffservMode,
    pub ack_filter: bool,
    pub wash: bool,
}

/// Everything needed to (re)build one egress iface's shaper tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceShaperPlan {
    pub iface: String,
    /// Dispatcher rate for the HTB classes (>= any single link's rate).
    pub aggregate_kbps: u32,
    pub links: Vec<LinkShaperSpec>,
}

/// Derive CAKE overhead/MPU from the link's encapsulation.
pub fn derive_overhead_mpu(kind: &WanLinkKind, vlan: &WanLinkVlanConfig) -> (i32, u16) {
    let vlan_bytes = match vlan {
        WanLinkVlanConfig::None => 0,
        WanLinkVlanConfig::Single { .. } => 4,
        WanLinkVlanConfig::QinQ { .. } => 8,
    };
    let (base, mpu) = match kind {
        WanLinkKind::Ethernet => (18, 84),
        WanLinkKind::PppoeNative { .. } => (34, 84),
        WanLinkKind::Pppd { .. } => (0, 64),
    };
    (base + vlan_bytes, mpu)
}

pub(crate) fn hx(v: u16) -> String {
    format!("{v:x}")
}

pub(crate) fn classid(chain_id: u16) -> String {
    format!("1:{}", hx(chain_id))
}

pub(crate) fn leaf_handle(chain_id: u16) -> String {
    format!("{}:", hx(LEAF_HANDLE_BASE + chain_id))
}

pub(crate) fn diffserv_arg(mode: DiffservMode) -> &'static str {
    match mode {
        DiffservMode::Diffserv4 => "diffserv4",
        DiffservMode::BestEffort => "besteffort",
    }
}

/// Canonical kernel `TCA_HTB_PARMS` readback properties captured after
/// installing or updating an HTB class. Recording native kernel psched ticks
/// (`buffer_ticks` / `cbuffer_ticks`) makes ownership checks immune to
/// userspace `iproute2` display rounding upgrades (`v6.12` -> `v6.16`+).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ObservedClassParams {
    pub buffer_ticks: u32,
    pub cbuffer_ticks: u32,
    #[serde(default)]
    pub quantum: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ObjectKey {
    Root,
    Class(u16),
    Cake(u16),
    Filter(u16),
}

// The default minor is chosen once per installation, outside the chain range.
// It ties a runtime receipt to this root even if another HTB reuses handle 1:.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Object {
    Root {
        default: u16,
        #[serde(default)]
        direct_qlen: Option<u32>,
    },
    Class {
        id: u16,
        rate_kbps: u32,
        #[serde(default)]
        observed: Option<ObservedClassParams>,
    },
    Cake(LinkShaperSpec),
    Filter(u16),
}

impl Object {
    pub(crate) fn root(default: u16) -> Self {
        Self::Root { default, direct_qlen: None }
    }

    pub(crate) fn class(id: u16, rate_kbps: u32) -> Self {
        Self::Class { id, rate_kbps, observed: None }
    }

    // Receipts can contain a partial tree in any order. Rebuild the order
    // used by objects(): root, default class, then class/leaf/fw per chain.
    pub(crate) fn install_order(&self) -> (u16, u8) {
        match self {
            Self::Root { .. } => (0, 0),
            Self::Class { id, .. } if *id > 1023 => (0, 1),
            Self::Class { id, .. } => (*id, 0),
            Self::Cake(link) => (link.chain_id, 1),
            Self::Filter(id) => (*id, 2),
        }
    }

    pub(crate) fn key(&self) -> ObjectKey {
        match self {
            Self::Root { .. } => ObjectKey::Root,
            Self::Class { id, .. } => ObjectKey::Class(*id),
            Self::Cake(link) => ObjectKey::Cake(link.chain_id),
            Self::Filter(id) => ObjectKey::Filter(*id),
        }
    }

    /// Compare desired semantic configuration, ignoring captured runtime
    /// readback fields (`direct_qlen`, `observed` burst/cburst/quantum).
    pub(crate) fn semantic_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Root { default: a, .. }, Self::Root { default: b, .. }) => a == b,
            (
                Self::Class { id: a1, rate_kbps: r1, .. },
                Self::Class { id: a2, rate_kbps: r2, .. },
            ) => a1 == a2 && r1 == r2,
            (Self::Cake(a), Self::Cake(b)) => a == b,
            (Self::Filter(a), Self::Filter(b)) => a == b,
            _ => false,
        }
    }

    /// Strip captured runtime readback fields before writing an in-flight
    /// `pending` journal intent for a newly added or changed object.
    pub(crate) fn without_observed(&self) -> Self {
        match self {
            Self::Root { default, .. } => Self::Root { default: *default, direct_qlen: None },
            Self::Class { id, rate_kbps, .. } => {
                Self::Class { id: *id, rate_kbps: *rate_kbps, observed: None }
            }
            Self::Cake(link) => Self::Cake(link.clone()),
            Self::Filter(id) => Self::Filter(*id),
        }
    }

    pub(crate) fn command(&self, iface: &str, action: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut push = |words: &[&str]| args.extend(words.iter().map(|s| s.to_string()));
        let install = action != "del";
        match self {
            Self::Root { default, .. } => {
                push(&["qdisc", action, "dev", iface, "root", "handle", ROOT, "htb"]);
                if install {
                    push(&["default", &format!("0x{default:x}")]);
                }
            }
            Self::Class { id, rate_kbps, .. } => {
                push(&["class", action, "dev", iface, "parent", ROOT, "classid", &classid(*id)]);
                if install {
                    let rate = format!("{rate_kbps}kbit");
                    push(&["htb", "rate", &rate, "ceil", &rate, "burst", "1600", "cburst", "1600"]);
                }
            }
            Self::Cake(link) => {
                push(&[
                    "qdisc",
                    action,
                    "dev",
                    iface,
                    "parent",
                    &classid(link.chain_id),
                    "handle",
                    &leaf_handle(link.chain_id),
                ]);
                if install {
                    push(&[
                        "cake",
                        "bandwidth",
                        &format!("{}kbit", link.egress_kbps),
                        "overhead",
                        &link.overhead.to_string(),
                    ]);
                    if link.mpu > 0 {
                        push(&["mpu", &link.mpu.to_string()]);
                    }
                    push(&[
                        diffserv_arg(link.diffserv),
                        if link.ack_filter { "ack-filter" } else { "no-ack-filter" },
                        if link.wash { "wash" } else { "nowash" },
                    ]);
                }
            }
            Self::Filter(id) => {
                // tc parses pref and fw handle as base-0 integers, classids as hex.
                let chain = id.to_string();
                push(&[
                    "filter", action, "dev", iface, "parent", ROOT, "protocol", "all", "pref",
                    &chain, "handle", &chain, "fw",
                ]);
                if install {
                    push(&["flowid", &classid(*id)]);
                }
            }
        }
        args
    }
}

pub(crate) fn objects(plan: &IfaceShaperPlan, default: u16) -> Result<Vec<Object>, String> {
    if plan.links.is_empty() || plan.aggregate_kbps == 0 {
        return Err("empty or zero-rate shaper plan".into());
    }
    let mut tree = vec![Object::root(default), Object::class(default, plan.aggregate_kbps)];
    let mut seen = HashSet::new();
    for link in &plan.links {
        let id = link.chain_id;
        if !(1..=1023).contains(&id) {
            return Err(format!("invalid shaper chain_id {id} (expected 1..=1023)"));
        }
        if !seen.insert(id) {
            return Err(format!("duplicate shaper chain_id {id}"));
        }
        if link.egress_kbps == 0 {
            return Err(format!("invalid shaper egress_kbps=0 for chain {id}"));
        }
        if link.mpu > CAKE_MAX_MPU {
            return Err(format!(
                "invalid CAKE mpu={} for chain {id} (iproute2 supports 0..={CAKE_MAX_MPU})",
                link.mpu
            ));
        }
        if !(CAKE_MIN_OVERHEAD..=CAKE_MAX_OVERHEAD).contains(&link.overhead) {
            return Err(format!(
                "invalid CAKE overhead={} for chain {id} (iproute2 supports {CAKE_MIN_OVERHEAD}..={CAKE_MAX_OVERHEAD})",
                link.overhead
            ));
        }
        tree.extend([
            Object::class(id, plan.aggregate_kbps),
            Object::Cake(link.clone()),
            Object::Filter(id),
        ]);
    }
    Ok(tree)
}

/// Carry forward captured runtime attributes (`direct_qlen`, `observed`) from
/// semantically unchanged objects in `old` onto `new`.
pub(crate) fn carry_forward_observed(old: &[Object], new: &mut [Object]) {
    let old_by_key: BTreeMap<ObjectKey, &Object> = old.iter().map(|o| (o.key(), o)).collect();
    for obj in new.iter_mut() {
        let Some(prev) = old_by_key.get(&obj.key()) else {
            continue;
        };
        if !prev.semantic_eq(obj) {
            continue;
        }
        match (*prev, obj) {
            (
                Object::Root { direct_qlen: prev_qlen, .. },
                Object::Root { direct_qlen: new_qlen, .. },
            ) => {
                *new_qlen = *prev_qlen;
            }
            (Object::Class { observed: prev_obs, .. }, Object::Class { observed: new_obs, .. }) => {
                *new_obs = prev_obs.clone();
            }
            _ => {}
        }
    }
}

/// `iproute2`'s `q_cake.c` omits `TCA_CAKE_MPU` when `mpu == 0`, so `tc qdisc change`
/// silently retains the previous non-zero `rate_mpu` in Linux `sch_cake.c`.
/// Clearing MPU back to zero therefore requires a two-step del + add rebuild.
pub(crate) fn requires_cake_rebuild(old: &Object, new: &Object) -> bool {
    matches!((old, new), (Object::Cake(a), Object::Cake(b)) if a.mpu != 0 && b.mpu == 0)
}

pub(crate) fn expand_transition(
    from: Option<Object>,
    to: Option<Object>,
) -> Vec<(Option<Object>, Option<Object>)> {
    if let (Some(a), Some(b)) = (&from, &to)
        && requires_cake_rebuild(a, b)
    {
        return vec![(Some(a.clone()), None), (None, Some(b.clone()))];
    }
    vec![(from, to)]
}

/// Add/update before pruning. Undo only acknowledged operations, in reverse
/// dependency order. Never try to repair a tree that no longer matches our observations.
pub(crate) fn changes(old: &[Object], new: &[Object]) -> Vec<(Option<Object>, Option<Object>)> {
    let old_by_key: BTreeMap<ObjectKey, &Object> = old.iter().map(|o| (o.key(), o)).collect();
    let new_keys: HashSet<ObjectKey> = new.iter().map(Object::key).collect();
    let mut ops = Vec::new();
    for obj in new {
        let before = old_by_key.get(&obj.key()).copied();
        if before.is_none_or(|b| !b.semantic_eq(obj)) {
            ops.extend(expand_transition(before.cloned(), Some(obj.clone())));
        }
    }
    for obj in old.iter().rev() {
        if !new_keys.contains(&obj.key()) {
            ops.push((Some(obj.clone()), None));
        }
    }
    ops
}

/// `iproute2 <= v6.12` kernel ticks written by `tc_calc_xmittime(rate, 1600)`
/// on Linux's 64 ns psched clock (`15.625` ticks/us): truncates intermediate
/// transmission time to integer microseconds (`u32`) before scaling to ticks.
pub(crate) fn ticks_iproute2_v612(bytes_per_sec: u64) -> u32 {
    if bytes_per_sec == 0 {
        return 0;
    }
    const TICK_IN_USEC: f64 = 15.625;
    let xmit_us = (1_000_000.0 * (1600.0 / bytes_per_sec as f64)) as u32;
    (xmit_us as f64 * TICK_IN_USEC) as u32
}

/// `iproute2 >= v6.16` kernel ticks written by `tc_calc_xmittime(rate, 1600)`
/// (`tc/tc_core.c`: `tc_core_time2tick(TIME_UNITS_PER_SEC * ((double)size / rate))`,
/// where `tc_core_time2tick(t) = ceil(t * tick_in_usec)`).
pub(crate) fn ticks_iproute2_v616(bytes_per_sec: u64) -> u32 {
    if bytes_per_sec == 0 {
        return 0;
    }
    const TICK_IN_USEC: f64 = 15.625;
    const TIME_UNITS_PER_SEC: f64 = 1_000_000.0;
    let xmit_us = TIME_UNITS_PER_SEC * (1600.0 / bytes_per_sec as f64);
    (xmit_us * TICK_IN_USEC).ceil() as u32
}

/// `iproute2 <= v6.12` `tc_calc_xmitsize(rate, ticks)` display bytes readback.
pub(crate) fn format_ticks_v612(bytes_per_sec: u64, ticks: u32) -> u64 {
    if bytes_per_sec == 0 {
        return 0;
    }
    const TICK_IN_USEC: f64 = 15.625;
    const TIME_UNITS_PER_SEC: f64 = 1_000_000.0;
    let readback_us = (ticks as f64 / TICK_IN_USEC) as u32;
    ((bytes_per_sec as f64 * readback_us as f64) / TIME_UNITS_PER_SEC) as u64
}

/// `iproute2 >= v6.16` `tc_calc_xmitsize(rate, ticks)` display bytes readback.
/// Strictly preserves upstream `tc/tc_core.c` IEEE-754 evaluation order:
/// `((double)rate * ((double)ticks / tick_in_usec)) / TIME_UNITS_PER_SEC`.
pub(crate) fn format_ticks_v616(bytes_per_sec: u64, ticks: u32) -> u64 {
    if bytes_per_sec == 0 {
        return 0;
    }
    const TICK_IN_USEC: f64 = 15.625;
    const TIME_UNITS_PER_SEC: f64 = 1_000_000.0;
    ((bytes_per_sec as f64) * ((ticks as f64) / TICK_IN_USEC) / TIME_UNITS_PER_SEC) as u64
}

/// Strict discrete validity check for initial capture (or interrupted pending
/// recovery before capture committed): only the exact kernel psched tick
/// produced by `iproute2 <= v6.12` or `iproute2 >= v6.16` for `burst 1600` is
/// accepted. No continuous interval tolerance is permitted.
pub(crate) fn is_valid_1600_burst_ticks(bytes_per_sec: u64, ticks: u32) -> bool {
    if bytes_per_sec == 0 {
        return false;
    }
    ticks == ticks_iproute2_v612(bytes_per_sec) || ticks == ticks_iproute2_v616(bytes_per_sec)
}

/// Strict discrete check that the `tc -j -d` formatted `burst`/`cburst` byte
/// count matches the given kernel `ticks` under either `iproute2 <= v6.12` or
/// `iproute2 >= v6.16` formatting rules.
pub(crate) fn burst_bytes_matches_ticks(bytes_per_sec: u64, ticks: u32, actual_bytes: u64) -> bool {
    if bytes_per_sec == 0 {
        return false;
    }
    actual_bytes == format_ticks_v612(bytes_per_sec, ticks)
        || actual_bytes == format_ticks_v616(bytes_per_sec, ticks)
}

pub(crate) fn expected_default_quantum(bytes_per_sec: u64) -> u64 {
    (bytes_per_sec / 10).clamp(1000, 200_000)
}
