//! Queue model and validation for WAN egress shapers.

use std::collections::HashSet;

use landscape_common::domain::wan::link::{WanLinkKind, WanLinkVlanConfig};
use landscape_common::domain::wan::shaper::DiffservMode;
use serde::{Deserialize, Serialize};

/// Landscape-owned root HTB major handle (`0x4c53` = ASCII `"LS"`).
///
/// Chosen within `0x0200..=0x7fff` to avoid common user scripts (`1:`),
/// leaf CAKE handles (`0x100 + chain_id`), and kernel auto-assigned handles
/// (`0x8000..=0xfffe`).
pub(crate) const ROOT_HTB_MAJOR: u16 = 0x4c53;
/// Landscape-owned default pass-through class minor under [`ROOT_HTB_MAJOR`].
pub(crate) const ROOT_HTB_DEFAULT_MINOR: u16 = 0x4cff;
/// Leaf CAKE handles start here so they match eBPF's
/// `skb->priority = ((0x100u + current_chain) << 16) | qos`.
pub(crate) const LEAF_HANDLE_BASE: u16 = 0x100;
/// Max CAKE MPU enforced by `tc-cake` / Landscape validation.
pub(crate) const CAKE_MAX_MPU: u16 = 256;
/// Min/max CAKE overhead enforced by `tc-cake` / Landscape validation.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ObjectKey {
    Root,
    Class(u16),
    Cake(u16),
    Filter(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Object {
    Root,
    Class { id: u16, rate_kbps: u32 },
    Cake(LinkShaperSpec),
    Filter(u16),
}

impl Object {
    pub(crate) fn key(&self) -> ObjectKey {
        match self {
            Self::Root => ObjectKey::Root,
            Self::Class { id, .. } => ObjectKey::Class(*id),
            Self::Cake(link) => ObjectKey::Cake(link.chain_id),
            Self::Filter(id) => ObjectKey::Filter(*id),
        }
    }
}

/// Validate `plan` and materialize the desired TC object list in install order:
/// root HTB, default pass-through class, then per-link class/cake/filter.
pub(crate) fn objects(plan: &IfaceShaperPlan) -> Result<Vec<Object>, String> {
    if plan.links.is_empty() || plan.aggregate_kbps == 0 {
        return Err("empty or zero-rate shaper plan".into());
    }
    let mut tree = vec![
        Object::Root,
        Object::Class {
            id: ROOT_HTB_DEFAULT_MINOR,
            rate_kbps: plan.aggregate_kbps,
        },
    ];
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
                "invalid CAKE mpu={} for chain {id} (supported 0..={CAKE_MAX_MPU})",
                link.mpu
            ));
        }
        if !(CAKE_MIN_OVERHEAD..=CAKE_MAX_OVERHEAD).contains(&link.overhead) {
            return Err(format!(
                "invalid CAKE overhead={} for chain {id} (supported {CAKE_MIN_OVERHEAD}..={CAKE_MAX_OVERHEAD})",
                link.overhead
            ));
        }
        tree.extend([
            Object::Class { id, rate_kbps: plan.aggregate_kbps },
            Object::Cake(link.clone()),
            Object::Filter(id),
        ]);
    }
    Ok(tree)
}
