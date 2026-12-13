//! Authoritative per-interface outcome contract for [`WanShaperDataplane`].

use std::collections::BTreeMap;

use crate::netlink::qdisc::IfaceShaperPlan;

/// Authoritative per-interface execution result reported by a shaper dataplane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfaceReconcileOutcome {
    /// Target plan is active and verified on this interface.
    /// `chains` lists the chain IDs currently confirmed shaped on the interface.
    Applied { ifindex: u32, chains: Vec<u16> },
    /// The managed shaper tree was confirmed removed from this interface.
    Removed { ifindex: u32 },
    /// The interface (and its prior kernel `ifindex`, when known) was confirmed
    /// absent (`ENODEV`) from the kernel, so its qdisc tree is gone.
    ConfirmedGone,
    /// Execution was deferred (for example, a desired `pppX` device has not
    /// appeared yet). Retain current control-plane state and retry later.
    Deferred { reason: String },
    /// Execution or verification failed; do not assume any prior tree is gone.
    Failed { error: String },
}

/// Aggregated result of a shaper dataplane reconcile or teardown run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub outcomes: BTreeMap<String, IfaceReconcileOutcome>,
    /// Global infrastructure failure (for example, state store unreadable or
    /// unsupported `tc` binary) that prevents trusting per-interface state.
    pub global_error: Option<String>,
}

impl ReconcileReport {
    pub fn with_global_error(error: impl Into<String>) -> Self {
        Self {
            outcomes: BTreeMap::new(),
            global_error: Some(error.into()),
        }
    }

    pub fn errors(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(err) = &self.global_error {
            out.push(("wan-shaper".to_string(), err.clone()));
        }
        for (iface, outcome) in &self.outcomes {
            if let IfaceReconcileOutcome::Failed { error } = outcome {
                out.push((iface.clone(), error.clone()));
            }
        }
        out
    }

    pub fn is_ok(&self) -> bool {
        self.global_error.is_none()
            && !self.outcomes.values().any(|o| matches!(o, IfaceReconcileOutcome::Failed { .. }))
    }
}

/// Executor for a set of per-iface shaper plans.
#[async_trait::async_trait]
pub trait WanShaperDataplane: Send + Sync {
    /// Apply `plans` and tear down any iface that is no longer desired.
    /// Failures are returned as `(iface, error)` and do not abort the rest.
    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)>;

    /// Tear down every iface currently managed.
    async fn teardown_all(&self) -> Vec<(String, String)>;

    /// Whether this dataplane implements authoritative per-interface reports
    /// (`reconcile_report_with_retirements` / `teardown_all_report_with_retirements`).
    fn supports_authoritative_report(&self) -> bool {
        false
    }

    /// Apply `plans` and return authoritative per-interface outcomes when
    /// supported by the implementation.
    async fn reconcile_report(&self, _plans: &[IfaceShaperPlan]) -> Option<ReconcileReport> {
        None
    }

    /// Tear down all managed interfaces and return authoritative per-interface
    /// outcomes when supported by the implementation.
    async fn teardown_all_report(&self) -> Option<ReconcileReport> {
        None
    }

    /// Pre-publish desired shaped chains before LAN XDP hooks attach, avoiding
    /// a startup bypass window. Implementations without an XDP switch no-op.
    async fn preseed_chains(&self, _plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Startup/readiness preflight validating runtime state storage and kernel
    /// tool support before shaper traffic depends on it.
    async fn preflight(&self) -> Result<(), String> {
        Ok(())
    }

    /// Apply `plans` and authoritatively evaluate any additional `retire_ifaces`
    /// that upper layers (such as XDP pre-published switches) are waiting to
    /// retire even if no receipt exists on disk yet.
    async fn reconcile_report_with_retirements(
        &self,
        plans: &[IfaceShaperPlan],
        _retire_ifaces: &[String],
    ) -> Option<ReconcileReport> {
        self.reconcile_report(plans).await
    }

    /// Tear down all managed interfaces and authoritatively evaluate any
    /// additional `retire_ifaces` tracked by upper layers.
    async fn teardown_all_report_with_retirements(
        &self,
        _retire_ifaces: &[String],
    ) -> Option<ReconcileReport> {
        self.teardown_all_report().await
    }

    /// Enter or exit conservative fail-safe TC handoff mode when startup
    /// pre-seeding cannot read desired shaper configuration (for example,
    /// transient database unavailability), preventing unshaped XDP bypass of
    /// residual kernel qdiscs until reconciliation succeeds.
    async fn set_fail_safe_handoff(&self, _enabled: bool) -> Result<(), String> {
        Ok(())
    }
}
