//! WAN egress shaper dataplane, backed by the `tc` binary.
//!
//! Layout per egress iface:
//!
//! ```text
//! root 1: htb (per-installation default class)
//!   |- class 1:<chain> htb rate/ceil=<aggregate>          (dispatcher)
//!   |     `- leaf cake <0x100+chain>: bandwidth=<egress_kbps> (the real shaper)
//!   `- filter fw handle=<chain>  flowid 1:<chain>          (skb->mark == chain)
//! ```
//!
//! HTB only dispatches by `skb->mark` (= chain id) and provides a default
//! class; the per-link rate limiting/pacing/overhead compensation lives on the
//! leaf `cake`. `sum(egress_kbps)` must not exceed the physical line rate, so
//! the aggregate class rate can stay high and let cake be the tight limiter.
//!
//! The module is split into three layers:
//! - [`model`]: queue objects, parameter validation, burst plausibility bounds,
//!   and diff/transition generation (including CAKE `mpu != 0 -> 0` rebuild).
//! - [`backend`]: typed `tc -j -d` parsing, `iproute2` capability preflight,
//!   device identity checks, and tree/filter verification.
//! - [`reconcile`]: journaled incremental transaction engine with unified
//!   error classification and controlled rollback.

mod backend;
mod model;
mod reconcile;

#[cfg(test)]
mod tests;

pub use model::{IfaceShaperPlan, LinkShaperSpec, derive_overhead_mpu};

pub(crate) use backend::RealTcBackend;
pub(crate) use model::Object;
pub(crate) use reconcile::{
    IfaceIdentity, Receipt, ReceiptJournal, ReconcileOutcome, preflight_tc_support, reconcile_iface,
};
