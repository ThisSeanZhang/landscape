//! Journaled incremental transaction engine with unified rollback and recovery.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::backend::{
    RealTcBackend, RollbackSnapshot, TcBackend, TcExecError, VerifyError, available,
    capture_installed_object, has_legacy_root_htb, managed_qdiscs, verify_identity_or_err,
    verify_rollback_ownership, verify_tree,
};
use super::model::{
    IfaceShaperPlan, Object, ObjectKey, carry_forward_observed, changes, expand_transition, objects,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IfaceIdentity {
    pub name: String,
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Receipt {
    pub index: u32,
    pub tree: Vec<Object>,
    // The only other possible state if the process died around a tc call.
    pub pending: Option<Vec<Object>>,
}

impl Receipt {
    pub(crate) fn chains(&self) -> Vec<u16> {
        let mut out: Vec<u16> = self
            .tree
            .iter()
            .filter_map(|o| match o {
                Object::Cake(link) => Some(link.chain_id),
                _ => None,
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReconcileOutcome {
    /// Target plan is active and verified on the interface.
    /// `dirty == false` guarantees zero disk writes are required.
    Applied { receipt: Receipt, dirty: bool, chains: Vec<u16> },
    /// Shaper tree was confirmed removed from the still-present interface.
    /// `dirty == false` guarantees no disk write/unlink is required.
    Removed { dirty: bool },
    /// Interface disappeared (`ENODEV`) during teardown; qdisc tree is gone.
    ConfirmedGone,
}

#[async_trait::async_trait]
pub(crate) trait ReceiptJournal: Send {
    async fn write(&mut self, receipt: Option<Receipt>) -> Result<(), String>;
}

enum StepFailure {
    DeviceGone(String),
    IdentityChanged(String),
    ForeignDrift(String),
    Transient(String),
    /// Command timed out (outcome unknown): halt conservatively without
    /// destructive rollback and preserve the diagnostic receipt on disk.
    UnknownOutcome(String),
    RollbackEligible(String),
}

impl StepFailure {
    fn message(&self) -> &str {
        match self {
            Self::DeviceGone(m)
            | Self::IdentityChanged(m)
            | Self::ForeignDrift(m)
            | Self::Transient(m)
            | Self::UnknownOutcome(m)
            | Self::RollbackEligible(m) => m,
        }
    }
}

async fn write_committed_receipt(
    journal: &mut dyn ReceiptJournal,
    index: u32,
    current: &[Object],
) -> Result<(), String> {
    let next = if current.is_empty() {
        None
    } else {
        Some(Receipt { index, tree: current.to_vec(), pending: None })
    };
    journal.write(next).await
}

fn from_verify_err(err: VerifyError) -> StepFailure {
    match err {
        VerifyError::DeviceGone(m) => StepFailure::DeviceGone(m),
        VerifyError::IdentityChanged(m) => StepFailure::IdentityChanged(m),
        VerifyError::Transient(m) => StepFailure::Transient(m),
        VerifyError::Mismatch { reason, foreign_detected: true } => {
            StepFailure::ForeignDrift(reason)
        }
        VerifyError::Mismatch { reason, foreign_detected: false } => {
            StepFailure::RollbackEligible(reason)
        }
    }
}

struct StepError {
    failure: StepFailure,
    /// When `backend.run_tc` succeeded before post-step readback capture failed,
    /// carry the reverse transition so rollback never loses track of the kernel
    /// mutation that already occurred.
    mutated_undo: Option<(Option<Object>, Option<Object>)>,
}

impl StepError {
    fn pre_mutation(failure: StepFailure) -> Self {
        Self { failure, mutated_undo: None }
    }
}

/// Build the strict set of live object states attributable to this transaction.
///
/// Every object in `old` and every completed step in `current` retains its
/// exact captured runtime attributes (`direct_qlen`, `buffer_ticks`,
/// `cbuffer_ticks`, `quantum`). Only an optional `in_flight_unobserved` object
/// whose `tc` command was just invoked without completing initial capture is
/// permitted to match without captured attributes.
fn build_allowed_states(
    old: &[Object],
    current: &[Object],
    in_flight_unobserved: Option<&Object>,
) -> BTreeMap<ObjectKey, Vec<Object>> {
    let mut allowed: BTreeMap<ObjectKey, Vec<Object>> = BTreeMap::new();
    let mut push_unique = |obj: Object| {
        let entry = allowed.entry(obj.key()).or_default();
        if !entry.contains(&obj) {
            entry.push(obj);
        }
    };
    for obj in old {
        push_unique(obj.clone());
    }
    for obj in current {
        push_unique(obj.clone());
    }
    if let Some(in_flight) = in_flight_unobserved {
        push_unique(in_flight.without_observed());
    }
    allowed
}

async fn apply_step(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    journal: &mut dyn ReceiptJournal,
    current: &mut Vec<Object>,
    from: Option<Object>,
    to: Option<Object>,
    rollback_audit: Option<(&BTreeMap<ObjectKey, Vec<Object>>, bool)>,
) -> Result<Option<Object>, StepError> {
    verify_identity_or_err(backend, id)
        .await
        .map_err(|e| StepError::pre_mutation(from_verify_err(e)))?;

    let (action, target_obj) = match (&from, &to) {
        (Some(_), Some(obj)) => ("change", obj),
        (None, Some(obj)) => ("add", obj),
        (Some(obj), None) => {
            if let Some((allowed, allow_unconfigured)) = rollback_audit {
                verify_rollback_ownership(backend, id, allowed, allow_unconfigured)
                    .await
                    .map_err(|e| StepError::pre_mutation(from_verify_err(e)))?;
            } else {
                verify_tree(backend, id, current, Some(obj))
                    .await
                    .map_err(|e| StepError::pre_mutation(from_verify_err(e)))?;
            }
            ("del", obj)
        }
        (None, None) => unreachable!(),
    };
    let args = target_obj.command(&id.name, action);

    let mut pending_next = current.clone();
    match (&from, &to) {
        (Some(old_obj), Some(new_obj)) => {
            let slot =
                pending_next.iter_mut().find(|o| o.key() == old_obj.key()).ok_or_else(|| {
                    StepError::pre_mutation(StepFailure::RollbackEligible(
                        "missing change target".into(),
                    ))
                })?;
            *slot = new_obj.without_observed();
        }
        (Some(old_obj), None) => pending_next.retain(|o| o.key() != old_obj.key()),
        (None, Some(new_obj)) => pending_next.push(new_obj.without_observed()),
        (None, None) => unreachable!(),
    }

    journal
        .write(Some(Receipt {
            index: id.index,
            tree: current.clone(),
            pending: Some(pending_next.clone()),
        }))
        .await
        .map_err(|e| {
            StepError::pre_mutation(StepFailure::RollbackEligible(format!(
                "journal write failed: {e}"
            )))
        })?;

    // Re-verify interface identity right before invoking `tc` to minimize the
    // race window after the async disk journal write.
    if let Err(err) = verify_identity_or_err(backend, id).await {
        let _ = write_committed_receipt(journal, id.index, current).await;
        return Err(StepError::pre_mutation(from_verify_err(err)));
    }

    if let Err(tc_err) = backend.run_tc(&args).await {
        match tc_err {
            TcExecError::SpawnFailed(m) | TcExecError::CommandFailed(m) => {
                // Subprocess never started or exited non-zero (explicit rejection):
                // this step did NOT commit. Never register `mutated_undo` and never
                // open an unobserved ownership candidate for `to`, and clear the
                // uncommitted `pending` intent on disk so neither rollback nor the
                // next restart can claim or delete an external same-key object.
                let _ = write_committed_receipt(journal, id.index, current).await;
                return Err(StepError::pre_mutation(StepFailure::RollbackEligible(m)));
            }
            TcExecError::TimedOut(m) => {
                // Kernel outcome is genuinely unknown: keep the diagnostic pending
                // receipt written before `run_tc` and halt without destructive
                // rollback rather than guessing ownership.
                return Err(StepError::pre_mutation(StepFailure::UnknownOutcome(m)));
            }
        }
    }

    let applied_obj = match to {
        Some(obj @ (Object::Root { .. } | Object::Class { .. })) => {
            let unobs = obj.without_observed();
            match capture_installed_object(backend, id, &unobs).await {
                Ok(captured) => {
                    if let Some(slot) = pending_next.iter_mut().find(|o| o.key() == captured.key())
                    {
                        *slot = captured.clone();
                    }
                    *current = pending_next;
                    Some(captured)
                }
                Err(err) => {
                    // `tc` already mutated the kernel! Advance `current` AND
                    // return the undo transition so rollback/recovery includes it.
                    *current = pending_next;
                    return Err(StepError {
                        failure: from_verify_err(err),
                        mutated_undo: Some((Some(unobs), from)),
                    });
                }
            }
        }
        Some(other) => {
            *current = pending_next;
            Some(other)
        }
        None => {
            *current = pending_next;
            None
        }
    };

    Ok(applied_obj)
}

fn live_matches_object(live: Option<&Object>, expected: Option<&Object>) -> bool {
    match (live, expected) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a == b
                || (a.semantic_eq(b)
                    && matches!(
                        b,
                        Object::Root { direct_qlen: None, .. }
                            | Object::Class { observed: None, .. }
                    ))
        }
        _ => false,
    }
}

struct RollbackPlan<'a> {
    old: &'a [Object],
    allowed: &'a BTreeMap<ObjectKey, Vec<Object>>,
    snapshot: RollbackSnapshot,
}

async fn run_rollback(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    journal: &mut dyn ReceiptJournal,
    current: &mut Vec<Object>,
    plan: RollbackPlan<'_>,
    undo: Vec<(Option<Object>, Option<Object>)>,
) -> Result<(), String> {
    let allow_unconfigured = plan.old.is_empty() || plan.allowed.is_empty();

    // Sync `current` to the proven live snapshot before stepping backward.
    *current = plan.snapshot.present.values().cloned().collect();
    current.sort_by_key(Object::install_order);

    for (from, to) in undo.into_iter().rev() {
        let key = from.as_ref().or(to.as_ref()).expect("undo transition has object").key();
        let live_obj = current.iter().find(|o| o.key() == key).cloned();
        if live_matches_object(live_obj.as_ref(), to.as_ref()) {
            // Already matches the baseline state (e.g., partial apply never
            // materialized this object); nothing to undo for this key.
            continue;
        }
        let actual_from = live_obj;
        for (sub_from, sub_to) in expand_transition(actual_from, to) {
            apply_step(
                backend,
                id,
                journal,
                current,
                sub_from,
                sub_to,
                Some((plan.allowed, allow_unconfigured)),
            )
            .await
            .map_err(|e| e.failure.message().to_string())?;
        }
    }

    let verified_old = verify_tree(backend, id, plan.old, None).await.map_err(|e| e.to_string())?;
    let next = if verified_old.is_empty() {
        None
    } else {
        Some(Receipt { index: id.index, tree: verified_old, pending: None })
    };
    journal.write(next).await
}

pub(crate) async fn preflight_tc_support(backend: &dyn TcBackend) -> Result<(), String> {
    backend.check_tc_support().await
}

pub(crate) async fn reconcile_iface(
    id: &IfaceIdentity,
    receipt: Option<&Receipt>,
    journal: &mut dyn ReceiptJournal,
    plan: Option<&IfaceShaperPlan>,
) -> Result<ReconcileOutcome, String> {
    static BACKEND: std::sync::OnceLock<RealTcBackend> = std::sync::OnceLock::new();
    let backend = BACKEND.get_or_init(RealTcBackend::new);
    reconcile_iface_with_backend(backend, id, receipt, journal, plan).await
}

pub(crate) async fn reconcile_iface_with_backend(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    receipt: Option<&Receipt>,
    journal: &mut dyn ReceiptJournal,
    plan: Option<&IfaceShaperPlan>,
) -> Result<ReconcileOutcome, String> {
    if let Err(err) = verify_identity_or_err(backend, id).await {
        if matches!(err, VerifyError::DeviceGone(_)) && plan.is_none() {
            return Ok(ReconcileOutcome::ConfirmedGone);
        }
        return Err(err.to_string());
    }

    let rows =
        managed_qdiscs(backend.show("qdisc", &id.name, None).await.map_err(|e| e.to_string())?);
    let mut recovered_dirty = false;
    let mut old = if available(backend, &id.name, &rows, true).await.map_err(|e| e.to_string())? {
        if receipt.is_some() {
            recovered_dirty = true;
        }
        Vec::new()
    } else {
        let Some(owner) = receipt.filter(|r| r.index == id.index) else {
            if has_legacy_root_htb(&rows) {
                return Err(format!(
                    "unowned legacy root qdisc (handle 1: default 0xfff) on '{}'; \
                     remove it manually before enabling managed reconciliation",
                    id.name
                ));
            }
            return Err("unowned root qdisc".into());
        };
        if let Some(next) = &owner.pending
            && let Ok(captured) = verify_tree(backend, id, next, None).await
        {
            recovered_dirty = true;
            captured
        } else {
            let captured =
                verify_tree(backend, id, &owner.tree, None).await.map_err(|e| e.to_string())?;
            if owner.pending.is_some() || captured != owner.tree {
                recovered_dirty = true;
            }
            captured
        }
    };

    old.sort_by_key(Object::install_order);
    let default = match old.first() {
        Some(Object::Root { default, .. }) => *default,
        None => rand::random_range(0x1000..0xffff),
        _ => return Err("invalid root receipt".into()),
    };
    let mut new = match plan {
        Some(p) => objects(p, default)?,
        None => Vec::new(),
    };
    carry_forward_observed(&old, &mut new);

    let ops = changes(&old, &new);
    if ops.is_empty() {
        return match plan {
            Some(_) => {
                let final_receipt = Receipt { index: id.index, tree: old, pending: None };
                let chains = final_receipt.chains();
                Ok(ReconcileOutcome::Applied {
                    receipt: final_receipt,
                    dirty: recovered_dirty,
                    chains,
                })
            }
            None => Ok(ReconcileOutcome::Removed { dirty: recovered_dirty }),
        };
    }

    // Verify local `tc` JSON capability before performing any kernel write.
    backend.check_tc_support().await?;

    let mut current = old.clone();
    let mut undo: Vec<(Option<Object>, Option<Object>)> = Vec::new();
    let allow_unconfigured = old.is_empty() || new.is_empty();

    for (from, to) in ops {
        match apply_step(backend, id, journal, &mut current, from.clone(), to.clone(), None).await {
            Ok(applied) => {
                undo.push((applied, from));
            }
            Err(step_err) => {
                let was_mutated = step_err.mutated_undo.is_some();
                if let Some(mutated) = step_err.mutated_undo {
                    undo.push(mutated);
                }
                match step_err.failure {
                    StepFailure::DeviceGone(msg) => {
                        if plan.is_none() {
                            return Ok(ReconcileOutcome::ConfirmedGone);
                        }
                        return Err(format!("interface disappeared mid-reconcile: {msg}"));
                    }
                    StepFailure::IdentityChanged(msg) => {
                        return Err(format!(
                            "interface identity changed mid-reconcile (halted without rollback): {msg}"
                        ));
                    }
                    StepFailure::ForeignDrift(msg) => {
                        if !was_mutated {
                            let _ = journal
                                .write(Some(Receipt {
                                    index: id.index,
                                    tree: current.clone(),
                                    pending: None,
                                }))
                                .await;
                        }
                        return Err(format!(
                            "external drift detected mid-reconcile (halted without rollback): {msg}"
                        ));
                    }
                    StepFailure::Transient(msg) => {
                        if !was_mutated {
                            let _ = journal
                                .write(Some(Receipt {
                                    index: id.index,
                                    tree: old,
                                    pending: Some(current),
                                }))
                                .await;
                        }
                        return Err(format!(
                            "transient observation error mid-reconcile (receipt preserved): {msg}"
                        ));
                    }
                    StepFailure::UnknownOutcome(msg) => {
                        return Err(format!(
                            "command outcome unknown mid-reconcile (halted without rollback, receipt preserved for diagnosis): {msg}"
                        ));
                    }
                    StepFailure::RollbackEligible(err) => {
                        let in_flight = if was_mutated { to.as_ref() } else { None };
                        let allowed = build_allowed_states(&old, &current, in_flight);
                        match verify_rollback_ownership(backend, id, &allowed, allow_unconfigured)
                            .await
                        {
                            Ok(snap) => {
                                let rollback = run_rollback(
                                    backend,
                                    id,
                                    journal,
                                    &mut current,
                                    RollbackPlan { old: &old, allowed: &allowed, snapshot: snap },
                                    undo,
                                )
                                .await;
                                return Err(format!("{err}; rollback: {rollback:?}"));
                            }
                            Err(VerifyError::Transient(t_err)) => {
                                return Err(format!(
                                    "{err}; transient failure during rollback audit (receipt preserved): {t_err}"
                                ));
                            }
                            Err(audit_err) => {
                                return Err(format!(
                                    "{err}; rollback halted due to external drift: {audit_err}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // Unified final verification handling (P0-315-03):
    // 1. Transient read failures retry once, then preserve pending receipt.
    // 2. Any mismatch MUST pass `verify_rollback_ownership` proving every live
    //    object belongs to `{old, new}` with zero foreign root/child/leaf filters;
    //    unattributable third-party changes halt conservatively without rollback.
    let final_check = match verify_tree(backend, id, &current, None).await {
        Ok(captured) => Ok(captured),
        Err(VerifyError::Transient(_)) => verify_tree(backend, id, &current, None).await,
        Err(other) => Err(other),
    };

    match final_check {
        Ok(captured) => match plan {
            Some(_) => {
                let final_receipt = Receipt { index: id.index, tree: captured, pending: None };
                let chains = final_receipt.chains();
                Ok(ReconcileOutcome::Applied { receipt: final_receipt, dirty: true, chains })
            }
            None => Ok(ReconcileOutcome::Removed { dirty: true }),
        },
        Err(VerifyError::DeviceGone(_)) if plan.is_none() => Ok(ReconcileOutcome::ConfirmedGone),
        Err(VerifyError::DeviceGone(msg)) => {
            Err(format!("interface disappeared before final verification: {msg}"))
        }
        Err(VerifyError::IdentityChanged(msg)) => Err(format!(
            "interface identity changed before final verification (halted without rollback): {msg}"
        )),
        Err(VerifyError::Transient(msg)) => {
            let _ = journal
                .write(Some(Receipt { index: id.index, tree: old, pending: Some(current) }))
                .await;
            Err(format!(
                "final verification transient failure (receipt preserved for recovery): {msg}"
            ))
        }
        Err(VerifyError::Mismatch { reason, .. }) => {
            // Every step in `ops` already completed initial capture, so final
            // verification rollback audit permits ZERO unobserved candidates.
            let allowed = build_allowed_states(&old, &current, None);
            match verify_rollback_ownership(backend, id, &allowed, allow_unconfigured).await {
                Ok(snap) => {
                    let rollback = run_rollback(
                        backend,
                        id,
                        journal,
                        &mut current,
                        RollbackPlan { old: &old, allowed: &allowed, snapshot: snap },
                        undo,
                    )
                    .await;
                    Err(format!("final verification failed ({reason}); rollback: {rollback:?}"))
                }
                Err(VerifyError::Transient(t_err)) => {
                    let _ = journal
                        .write(Some(Receipt { index: id.index, tree: old, pending: Some(current) }))
                        .await;
                    Err(format!(
                        "final verification transient failure during rollback audit (receipt preserved for recovery): {t_err}"
                    ))
                }
                Err(drift_err) => {
                    let _ = journal
                        .write(Some(Receipt { index: id.index, tree: old, pending: Some(current) }))
                        .await;
                    Err(format!(
                        "final verification detected external drift (halted without rollback): {reason}; {drift_err}"
                    ))
                }
            }
        }
    }
}
