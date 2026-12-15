//! Declarative netlink TC reconciler keyed by Landscape's magic root HTB
//! handle (`0x4c53:` + `default 0x4cff`).
//!
//! Ownership contract (assuming a single Landscape instance per netns):
//! - Unconfigured interfaces (empty, kernel default leaf, or implicit `mq`)
//!   are safe to install onto.
//! - Interfaces carrying our dedicated `0x4c53:` (`default 0x4cff`) root HTB
//!   are exclusively owned by Landscape: root-level HTB classes, leaf CAKE
//!   qdiscs, and root `fw` filters are declaratively converged to the desired
//!   plan with no disk receipt files or rollback WAL. Any filters attached to
//!   child classes or CAKE leaves are cleared when their parent object is
//!   rebuilt/removed or during full-tree teardown.
//! - Any other root qdisc (including a degraded/altered `4c53:` root or
//!   third-party qdiscs) fails closed and is never modified.

use std::collections::{BTreeMap, HashSet};

use netlink_packet_route::tc::TcHandle;

use super::backend::{
    RealTcBackend, TcAction, TcBackend, TcExecError, VerifyError, available,
    has_landscape_root_handle, has_managed_root_htb, live_class_matches, live_filter_matches,
    managed_qdiscs, verify_identity_or_err,
};
use super::model::{IfaceShaperPlan, Object, ROOT_HTB_MAJOR, objects};
use super::nla::{
    LiveCakeQdisc, LiveClass, LiveFilter, LiveFwFilter, LiveHtbClass, LiveQdisc, ROOT_HTB_HANDLE,
    cake_leaf_handle, class_handle,
};
use crate::netlink::NetlinkClient;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IfaceIdentity {
    pub name: String,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReconcileOutcome {
    /// Target plan is active on the interface.
    Applied { chains: Vec<u16> },
    /// Shaper tree was confirmed removed (or already absent) on the interface.
    Removed,
    /// Interface disappeared (`ENODEV`) during teardown; qdisc tree is gone.
    ConfirmedGone,
}

pub(crate) async fn preflight_tc_support(backend: &dyn TcBackend) -> Result<(), String> {
    backend.check_tc_support().await
}

pub(crate) async fn reconcile_iface_with_client(
    client: &NetlinkClient,
    id: &IfaceIdentity,
    plan: Option<&IfaceShaperPlan>,
) -> Result<ReconcileOutcome, String> {
    let backend = RealTcBackend::with_client(client.clone());
    reconcile_iface_with_backend(&backend, id, plan).await
}

#[cfg(test)]
pub(crate) async fn reconcile_iface(
    id: &IfaceIdentity,
    plan: Option<&IfaceShaperPlan>,
) -> Result<ReconcileOutcome, String> {
    let backend = RealTcBackend::new();
    reconcile_iface_with_backend(&backend, id, plan).await
}

fn plan_chains(desired: &[Object]) -> Vec<u16> {
    let mut chains: Vec<u16> = desired
        .iter()
        .filter_map(|o| match o {
            Object::Cake(link) => Some(link.chain_id),
            _ => None,
        })
        .collect();
    chains.sort_unstable();
    chains.dedup();
    chains
}

async fn apply_checked(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    action: TcAction,
    obj: &Object,
) -> Result<(), TcExecError> {
    match verify_identity_or_err(backend, id).await {
        Ok(()) => backend.apply_object(id, action, obj).await,
        Err(VerifyError::DeviceGone(m)) => Err(TcExecError::DeviceGone(m)),
        Err(other) => Err(TcExecError::Failed(other.to_string())),
    }
}

pub(crate) async fn reconcile_iface_with_backend(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    plan: Option<&IfaceShaperPlan>,
) -> Result<ReconcileOutcome, String> {
    if let Err(err) = verify_identity_or_err(backend, id).await {
        if matches!(err, VerifyError::DeviceGone(_)) && plan.is_none() {
            return Ok(ReconcileOutcome::ConfirmedGone);
        }
        return Err(err.to_string());
    }

    let qdiscs = managed_qdiscs(backend.list_qdiscs(id).await.map_err(|e| e.to_string())?);
    let is_owned = has_managed_root_htb(&qdiscs);

    // ---- Teardown path (`plan == None`) ----
    let Some(plan) = plan else {
        if !is_owned {
            if has_landscape_root_handle(&qdiscs) {
                return Err(format!(
                    "degraded or modified 4c53: root qdisc on '{}'; refusing to assume removed",
                    id.name
                ));
            }
            // No `0x4c53:` root is present (interface is unconfigured or holds
            // an unrelated foreign root qdisc); leave kernel state untouched.
            return Ok(ReconcileOutcome::Removed);
        }
        match apply_checked(backend, id, TcAction::Del, &Object::Root).await {
            Ok(()) => return Ok(ReconcileOutcome::Removed),
            Err(TcExecError::DeviceGone(_)) => return Ok(ReconcileOutcome::ConfirmedGone),
            Err(TcExecError::Failed(msg)) => return Err(msg),
        }
    };

    let is_unconfigured = if is_owned {
        false
    } else {
        available(backend, id, &qdiscs, true).await.map_err(|e| e.to_string())?
    };

    if !is_owned && !is_unconfigured {
        return Err(format!("unowned root qdisc on '{}'", id.name));
    }

    // ---- Validate desired plan ----
    let desired = objects(plan)?;
    let chains = plan_chains(&desired);

    // ---- Fresh install onto unconfigured interface ----
    if !is_owned {
        backend.check_tc_support().await?;
        for obj in &desired {
            apply_checked(backend, id, TcAction::Add, obj).await.map_err(|e| e.to_string())?;
        }
        return Ok(ReconcileOutcome::Applied { chains });
    }

    // ---- Declarative convergence against live `0x4c53:` tree ----
    let live_classes =
        backend.list_classes(id, Some(ROOT_HTB_HANDLE)).await.map_err(|e| e.to_string())?;
    let live_filters =
        backend.list_filters(id, ROOT_HTB_HANDLE).await.map_err(|e| e.to_string())?;

    let mut htb_classes: BTreeMap<u16, &LiveHtbClass> = BTreeMap::new();
    let mut extra_classes: Vec<(TcHandle, TcHandle)> = Vec::new();
    for cls in &live_classes {
        match cls {
            LiveClass::Htb(c) if c.handle.major == ROOT_HTB_MAJOR => {
                htb_classes.insert(c.handle.minor, c);
            }
            LiveClass::Htb(c) => extra_classes.push((c.parent, c.handle)),
            LiveClass::Other { parent, handle, .. } => extra_classes.push((*parent, *handle)),
            LiveClass::Mq { .. } => {}
        }
    }

    let mut cakes_by_class: BTreeMap<u16, &LiveCakeQdisc> = BTreeMap::new();
    let mut non_cake_leaves: Vec<(TcHandle, TcHandle)> = Vec::new();
    for q in &qdiscs {
        match q {
            LiveQdisc::RootHtb(_) => {}
            LiveQdisc::Cake(c) if c.parent.major == ROOT_HTB_MAJOR => {
                cakes_by_class.insert(c.parent.minor, c);
            }
            LiveQdisc::Cake(c) => non_cake_leaves.push((c.parent, c.handle)),
            LiveQdisc::Other { parent, handle, .. }
                if parent.major == ROOT_HTB_MAJOR && *handle != TcHandle::UNSPEC =>
            {
                non_cake_leaves.push((*parent, *handle));
            }
            LiveQdisc::DefaultLeaf { parent, handle, .. }
                if parent.major == ROOT_HTB_MAJOR && *handle != TcHandle::UNSPEC =>
            {
                non_cake_leaves.push((*parent, *handle));
            }
            _ => {}
        }
    }

    let mut fw_filters: BTreeMap<u16, Vec<&LiveFwFilter>> = BTreeMap::new();
    let mut foreign_filters: Vec<(u16, u16, u32, String, TcHandle)> = Vec::new();
    for flt in &live_filters {
        match flt {
            LiveFilter::Fw(f) => {
                fw_filters.entry(f.pref).or_default().push(f);
            }
            LiveFilter::FwProtoHeader { .. } => {}
            LiveFilter::Other { kind, pref, protocol, chain, handle } => {
                foreign_filters.push((*pref, *protocol, *chain, kind.clone(), *handle));
            }
        }
    }

    let mut desired_classes: HashSet<u16> = HashSet::new();
    let mut desired_cakes: HashSet<u16> = HashSet::new();
    let mut desired_filters: HashSet<u16> = HashSet::new();
    let mut mutated = false;

    // 0. Remove any foreign/malformed root filters BEFORE adding desired `fw`
    //    filters so same-pref classifier conflicts or `handle=0` proto deletions
    //    cannot interfere with newly installed desired filters.
    for (pref, protocol, chain, kind, handle) in foreign_filters {
        verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
        backend
            .delete_stale_filter(id, ROOT_HTB_HANDLE, pref, protocol, chain, &kind, handle)
            .await
            .map_err(|e| e.to_string())?;
        mutated = true;
    }

    // 1. Add / update desired objects (classes -> cakes -> filters).
    for obj in &desired {
        match obj {
            Object::Root => {}
            Object::Class { id: minor, rate_kbps } => {
                desired_classes.insert(*minor);
                match htb_classes.get(minor) {
                    Some(live) if live_class_matches(live, *minor, *rate_kbps) => {}
                    Some(_) => {
                        apply_checked(backend, id, TcAction::Change, obj)
                            .await
                            .map_err(|e| e.to_string())?;
                        mutated = true;
                    }
                    None => {
                        apply_checked(backend, id, TcAction::Add, obj)
                            .await
                            .map_err(|e| e.to_string())?;
                        mutated = true;
                    }
                }
            }
            Object::Cake(link) => {
                desired_cakes.insert(link.chain_id);
                // If an unexpected non-CAKE qdisc sits on this class, remove it first.
                let class_parent = class_handle(link.chain_id);
                non_cake_leaves.retain(|&(parent, _)| parent != class_parent);
                for q in &qdiscs {
                    match q {
                        LiveQdisc::Other { parent, handle, .. }
                        | LiveQdisc::DefaultLeaf { parent, handle, .. }
                            if *parent == class_parent && *handle != TcHandle::UNSPEC =>
                        {
                            verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
                            backend
                                .delete_stale_qdisc(id, *parent, *handle)
                                .await
                                .map_err(|e| e.to_string())?;
                            mutated = true;
                        }
                        _ => {}
                    }
                }

                match cakes_by_class.get(&link.chain_id) {
                    Some(live) if live.matches_spec(link) => {}
                    Some(live) => {
                        // Rebuild CAKE if its handle differs or when clearing MPU back to 0.
                        let needs_rebuild = live.handle != cake_leaf_handle(link.chain_id)
                            || (live.mpu != 0 && link.mpu == 0);
                        if needs_rebuild {
                            verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
                            backend
                                .delete_stale_qdisc(id, live.parent, live.handle)
                                .await
                                .map_err(|e| e.to_string())?;
                            apply_checked(backend, id, TcAction::Add, obj)
                                .await
                                .map_err(|e| e.to_string())?;
                        } else {
                            apply_checked(backend, id, TcAction::Change, obj)
                                .await
                                .map_err(|e| e.to_string())?;
                        }
                        mutated = true;
                    }
                    None => {
                        apply_checked(backend, id, TcAction::Add, obj)
                            .await
                            .map_err(|e| e.to_string())?;
                        mutated = true;
                    }
                }
            }
            Object::Filter(fid) => {
                desired_filters.insert(*fid);
                let live_list = fw_filters.get(fid).map(Vec::as_slice).unwrap_or(&[]);
                let exact_match = live_list.len() == 1 && live_filter_matches(live_list[0], *fid);
                if !exact_match {
                    for stale in live_list {
                        verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
                        backend
                            .delete_stale_filter(
                                id,
                                ROOT_HTB_HANDLE,
                                stale.pref,
                                stale.protocol,
                                stale.chain,
                                "fw",
                                TcHandle::from(stale.mark),
                            )
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    apply_checked(backend, id, TcAction::Add, obj)
                        .await
                        .map_err(|e| e.to_string())?;
                    mutated = true;
                }
            }
        }
    }

    // 2. Prune stale objects under our `0x4c53:` root (filters -> leaf qdiscs -> classes).
    for (pref, list) in &fw_filters {
        if !desired_filters.contains(pref) {
            for stale in list {
                verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
                backend
                    .delete_stale_filter(
                        id,
                        ROOT_HTB_HANDLE,
                        stale.pref,
                        stale.protocol,
                        stale.chain,
                        "fw",
                        TcHandle::from(stale.mark),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                mutated = true;
            }
        }
    }

    for (minor, cake) in &cakes_by_class {
        if !desired_cakes.contains(minor) {
            verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
            backend
                .delete_stale_qdisc(id, cake.parent, cake.handle)
                .await
                .map_err(|e| e.to_string())?;
            mutated = true;
        }
    }
    for (parent, handle) in non_cake_leaves {
        verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
        backend.delete_stale_qdisc(id, parent, handle).await.map_err(|e| e.to_string())?;
        mutated = true;
    }

    for (minor, cls) in &htb_classes {
        if !desired_classes.contains(minor) {
            verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
            backend
                .delete_stale_class(id, cls.parent, cls.handle)
                .await
                .map_err(|e| e.to_string())?;
            mutated = true;
        }
    }
    for (parent, handle) in extra_classes {
        verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
        backend.delete_stale_class(id, parent, handle).await.map_err(|e| e.to_string())?;
        mutated = true;
    }

    if mutated {
        verify_identity_or_err(backend, id).await.map_err(|e| e.to_string())?;
    }

    Ok(ReconcileOutcome::Applied { chains })
}
