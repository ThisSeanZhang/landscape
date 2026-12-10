//! `tc`-backed [`WanShaperDataplane`] implementation.

use std::collections::HashSet;

use tokio::sync::Mutex;

use super::WanShaperDataplane;
use crate::netlink::qdisc::{self, IfaceShaperPlan};

/// Applies shaper plans by shelling out to `tc` and tracks which ifaces
/// currently carry our tree so removed ifaces can be torn down.
#[derive(Default)]
pub struct TcShaperDataplane {
    /// Serializes whole reconcile/teardown runs so concurrent callers cannot
    /// interleave `tc` commands for the same iface.
    op: Mutex<()>,
    applied: Mutex<HashSet<String>>,
}

impl TcShaperDataplane {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
impl WanShaperDataplane for TcShaperDataplane {
    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        let _op = self.op.lock().await;
        let desired: HashSet<String> = plans.iter().map(|p| p.iface.clone()).collect();
        let mut errors = Vec::new();

        let stale: Vec<String> = {
            let applied = self.applied.lock().await;
            applied.difference(&desired).cloned().collect()
        };
        for iface in stale {
            if let Err(err) = qdisc::teardown_iface(&iface).await {
                errors.push((iface.clone(), err));
            }
            self.applied.lock().await.remove(&iface);
        }

        for plan in plans {
            // `tc` cannot install a qdisc on a device that does not exist yet
            // (e.g. a pppX interface created after boot); defer it until an
            // iface-up event triggers the next reconcile.
            if crate::get_iface_by_name(&plan.iface).await.is_none() {
                tracing::debug!(iface = %plan.iface, "wan shaper: iface missing, deferring");
                continue;
            }
            // Register before applying so a half-built tree can be torn down later.
            self.applied.lock().await.insert(plan.iface.clone());
            if let Err(err) = qdisc::apply_plan(plan).await {
                errors.push((plan.iface.clone(), err));
            }
        }

        errors
    }

    async fn teardown_all(&self) -> Vec<(String, String)> {
        let _op = self.op.lock().await;
        let all: Vec<String> = self.applied.lock().await.iter().cloned().collect();
        let mut errors = Vec::new();
        for iface in all {
            if let Err(err) = qdisc::teardown_iface(&iface).await {
                errors.push((iface.clone(), err));
            }
            self.applied.lock().await.remove(&iface);
        }
        errors
    }
}
