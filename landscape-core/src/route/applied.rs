//! The dataplane writers run independently. Stage their successful changes
//! and publish them only from the single kernel reconciliation worker.

use std::collections::{HashMap, HashSet};

use landscape_common::{
    database::FlowId,
    domain::ddns::IpFamily,
    event::hub::{AppliedRoute, AppliedRoutes},
    route::{
        RouteTargetInfo, WanRouteTarget,
        dataplane::{FlowWanTargets, WanTargetBatch},
    },
};

use super::IpRouteService;

#[derive(Default)]
pub(super) struct RouteChanges {
    pub(super) v4: FamilyChanges,
    pub(super) v6: FamilyChanges,
    published: AppliedRoutes,
}

#[derive(Default)]
pub(super) struct FamilyChanges {
    revision: u64,
    // Fence eBPF writes that started before their inputs changed.
    last_flow_input_change: u64,
    pending_default: Option<u64>,
    pending: HashMap<FlowId, bool>,
    selectors: HashMap<FlowId, FlowWanTargets>,
    invalidated: HashSet<FlowId>,
    default: Option<WanRouteTarget>,
    kernel: Vec<RouteTargetInfo>,
}

impl FamilyChanges {
    fn stage(&mut self, id: FlowId, available: bool) {
        self.revision += 1;
        self.pending.insert(id, available);
    }

    pub(super) fn require_default_refresh(&mut self) {
        self.revision += 1;
        self.pending_default = Some(self.revision);
    }

    pub(super) fn set_default(&mut self, started: u64, target: Option<&WanRouteTarget>) {
        if self.pending_default.is_some_and(|revision| revision > started) {
            return;
        }
        self.pending_default = None;
        if self.invalidated.remove(&0) || self.default.as_ref() != target {
            self.default = target.cloned();
            self.stage(0, target.is_some());
        }
    }

    // Selector values omit the source address and gateway. Remember which
    // selectors used a replaced session even if the next batch looks identical.
    fn session_changed(&mut self, old: Option<&WanRouteTarget>, refresh_default: bool) {
        self.revision += 1;
        self.last_flow_input_change = self.revision;
        if refresh_default {
            self.pending_default = Some(self.revision);
        }
        let Some(old) = old else { return };
        // Kernel nexthops have their source address and MAC normalized.
        if self.default.as_ref() == Some(old)
            || self
                .kernel
                .iter()
                .any(|hop| hop.ifindex == old.info.ifindex && hop.gateway_ip == old.info.gateway_ip)
        {
            self.invalidated.insert(0);
        }
        for (&id, selector) in &self.selectors {
            if selector
                .candidates
                .iter()
                .any(|c| c.ifindex == old.info.ifindex && c.link_chain_id == old.link_chain_id)
            {
                self.invalidated.insert(id);
            }
        }
    }

    fn set_flows(&mut self, flows: &[FlowWanTargets]) {
        for flow in flows {
            let mut flow = flow.clone();
            // A zero-weight standby does not carry existing connections.
            flow.candidates.retain(|c| c.weight > 0);
            let id = flow.flow_id;
            let invalid = self.invalidated.remove(&id);
            if flow.candidates.is_empty() {
                if self.selectors.remove(&id).is_some() {
                    self.stage(id, false);
                }
            } else if invalid || self.selectors.get(&id) != Some(&flow) {
                self.selectors.insert(id, flow);
                self.stage(id, true);
            }
        }
    }

    fn publish(
        &mut self,
        revision: u64,
        kernel: Option<&[RouteTargetInfo]>,
        published: &mut HashMap<FlowId, AppliedRoute>,
    ) -> bool {
        // A concurrent update will be picked up by the next pass.
        let Some(kernel) =
            kernel.filter(|_| self.revision == revision && self.pending_default.is_none())
        else {
            return false;
        };
        if self.kernel != kernel {
            self.kernel = kernel.to_vec();
            self.pending.insert(0, self.default.is_some());
        }
        // An invalidated selector still awaits its next successful eBPF
        // write. Other flows in the same family can progress independently.
        let ready = self.pending.extract_if(|id, _| !self.invalidated.contains(id));
        let mut changed = false;
        for (id, available) in ready {
            let entry = published.entry(id).or_default();
            entry.generation += 1;
            entry.available = available && (id != 0 || !kernel.is_empty());
            changed = true;
        }
        changed
    }
}

impl IpRouteService {
    pub(super) fn route_changes(&self) -> std::sync::MutexGuard<'_, RouteChanges> {
        self.route_changes.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn default_refresh_pending(&self) -> bool {
        let changes = self.route_changes();
        changes.v4.pending_default.is_some() || changes.v6.pending_default.is_some()
    }

    // Called while the changed health or intent is still write-locked.
    pub(super) fn default_inputs_changed(&self, family: IpFamily, refresh_flows: bool) {
        let mut changes = self.route_changes();
        let family = match family {
            IpFamily::Ipv4 => &mut changes.v4,
            IpFamily::Ipv6 => &mut changes.v6,
        };
        family.require_default_refresh();
        if refresh_flows {
            family.last_flow_input_change = family.revision;
        }
    }

    pub(super) fn route_revisions(&self) -> (u64, u64) {
        let changes = self.route_changes();
        (changes.v4.revision, changes.v6.revision)
    }

    pub(super) fn session_changed(
        &self,
        family: IpFamily,
        old: Option<&WanRouteTarget>,
        refresh_default: bool,
    ) {
        let mut changes = self.route_changes();
        match family {
            IpFamily::Ipv4 => changes.v4.session_changed(old, refresh_default),
            IpFamily::Ipv6 => changes.v6.session_changed(old, refresh_default),
        }
    }

    pub(super) fn stage_flow_targets(&self, batch: &WanTargetBatch, started: Option<(u64, u64)>) {
        let mut changes = self.route_changes();
        let before = (changes.v4.revision, changes.v6.revision);
        // A WAN change schedules a full flow refresh. Don't let an earlier
        // write acknowledge that change. Explicit clears use no WAN snapshot.
        if started.is_none_or(|(v4, _)| v4 >= changes.v4.last_flow_input_change) {
            changes.v4.set_flows(&batch.v4);
        }
        if started.is_none_or(|(_, v6)| v6 >= changes.v6.last_flow_input_change) {
            changes.v6.set_flows(&batch.v6);
        }
        if before != (changes.v4.revision, changes.v6.revision) {
            self.kernel_default_notify.notify_one();
        }
    }

    pub(super) async fn reconcile_kernel_routes(&self) {
        let (v4, v6) = self.route_revisions();
        self.reconcile_kernel_wan_policy_ipv4().await;
        self.reconcile_kernel_default_ipv4().await;
        self.reconcile_kernel_default_ipv6().await;

        let snapshot = {
            let policy = self.kernel_wan_policy_ipv4_cache.read().await;
            let ipv4 = self.kernel_default_ipv4_cache.read().await;
            let ipv6 = self.kernel_default_ipv6_cache.read().await;
            let mut changes = self.route_changes();
            let RouteChanges { v4: changes4, v6: changes6, published } = &mut *changes;
            // Even a non-default WAN change can supersede this pass without
            // changing any selectors. Do not leave pending updates until the tick.
            if (v4, v6) != (changes4.revision, changes6.revision) {
                self.kernel_default_notify.notify_one();
            }
            let changed4 =
                policy.is_some() && changes4.publish(v4, ipv4.as_deref(), &mut published.ipv4);
            let changed6 = changes6.publish(v6, ipv6.as_deref(), &mut published.ipv6);
            (changed4 || changed6).then(|| published.clone())
        };
        if let Some(snapshot) = snapshot {
            self.route_events.send_applied(snapshot);
        }
    }
}
