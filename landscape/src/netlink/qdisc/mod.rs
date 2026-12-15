//! WAN egress shaper dataplane, backed by native `rtnetlink` TC messages.
//!
//! Layout per egress iface:
//!
//! ```text
//! root 4c53: htb (default 4cff)
//!   |- class 4c53:4cff htb rate/ceil=<aggregate>           (unshaped pass-through)
//!   |- class 4c53:<chain> htb rate/ceil=<aggregate>        (dispatcher)
//!   |     `- leaf cake <0x100+chain>: bandwidth=<egress_kbps> (the real shaper)
//!   `- filter fw handle=<chain> flowid 4c53:<chain>        (skb->mark == chain)
//! ```
//!
//! HTB only dispatches by `skb->mark` (= chain id) and provides a default
//! class; the per-link rate limiting/pacing/overhead compensation lives on the
//! leaf `cake`. `0x4c53` (ASCII `"LS"`) + `default 0x4cff` uniquely identifies
//! Landscape-managed trees directly in kernel state without disk receipt files.
//!
//! The module is split into four layers:
//! - [`model`]: queue objects and parameter validation.
//! - [`nla`]: Linux `<linux/pkt_sched.h>` / `<linux/pkt_cls.h>` NLA codecs and
//!   strongly-typed live kernel snapshots.
//! - [`backend`]: native `rtnetlink` TC backend, device identity checks, and
//!   root ownership predicates.
//! - [`reconcile`]: declarative netlink convergence engine.

mod backend;
mod model;
mod nla;
mod reconcile;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) static KERNEL_TC_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub use model::{IfaceShaperPlan, LinkShaperSpec, derive_overhead_mpu};

pub(crate) use backend::RealTcBackend;
pub(crate) use nla::is_managed_root_htb_message;
pub(crate) use reconcile::{
    IfaceIdentity, ReconcileOutcome, preflight_tc_support, reconcile_iface_with_client,
};
