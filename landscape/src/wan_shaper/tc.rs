//! Native `rtnetlink`-backed [`WanShaperDataplane`] implementation.
//!
//! Ownership is identified directly from kernel TC state via Landscape's magic
//! root HTB handle (`0x4c53:` + `default 0x4cff`), so no disk receipt files or
//! lock directories are needed. Previously shaped interfaces are discovered
//! directly via a netns-wide qdisc dump (`RTM_GETQDISC` with `ifindex = 0`).

use std::collections::{BTreeMap, BTreeSet};

use super::{IfaceReconcileOutcome, ReconcileReport, WanShaperDataplane};
use crate::netlink::NetlinkClient;
use crate::netlink::qdisc::{
    self, IfaceIdentity, IfaceShaperPlan, RealTcBackend, ReconcileOutcome,
    is_managed_root_htb_message,
};

#[derive(Clone, Default)]
pub struct TcShaperDataplane {
    netlink: NetlinkClient,
}

impl TcShaperDataplane {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_netlink(netlink: NetlinkClient) -> Self {
        Self { netlink }
    }

    /// Startup/preflight check confirming netlink TC operations are available.
    pub async fn preflight(&self) -> Result<(), String> {
        let backend = RealTcBackend::with_client(self.netlink.clone());
        qdisc::preflight_tc_support(&backend).await
    }

    /// Discover all interfaces in the current netns that currently hold
    /// Landscape's magic root HTB (`0x4c53:` + `default 0x4cff`).
    async fn discover_managed_ifaces(&self) -> Result<Vec<(String, u32)>, String> {
        let msgs = self
            .netlink
            .dump_all_qdiscs()
            .await
            .map_err(|e| format!("discover managed shaper qdiscs: {e}"))?;
        let mut ifindexes = BTreeSet::new();
        for msg in &msgs {
            if is_managed_root_htb_message(msg) && msg.header.index > 0 {
                ifindexes.insert(msg.header.index as u32);
            }
        }
        let mut found = Vec::with_capacity(ifindexes.len());
        for ifindex in ifindexes {
            if let Some(dev) = self.netlink.probe_iface_by_index(ifindex).await? {
                found.push((dev.iface_name, dev.index));
            }
        }
        Ok(found)
    }

    async fn apply_report_with_retirements(
        &self,
        plans: &[IfaceShaperPlan],
        retire_ifaces: &[String],
    ) -> ReconcileReport {
        let managed = match self.discover_managed_ifaces().await {
            Ok(list) => list,
            Err(err) => return ReconcileReport::with_global_error(err),
        };

        let mut report = ReconcileReport::default();
        let mut work: BTreeMap<String, Option<&IfaceShaperPlan>> =
            managed.into_iter().map(|(name, _)| (name, None)).collect();
        for iface in retire_ifaces {
            work.entry(iface.clone()).or_insert(None);
        }
        for plan in plans {
            work.insert(plan.iface.clone(), Some(plan));
        }

        for (iface, plan) in work {
            let dev = match self.netlink.probe_iface_by_name(&iface).await {
                Ok(Some(dev)) => dev,
                Ok(None) => {
                    if plan.is_some() {
                        tracing::debug!(%iface, "wan shaper: iface absent (ENODEV), deferring");
                        report.outcomes.insert(
                            iface,
                            IfaceReconcileOutcome::Deferred {
                                reason: "interface not present yet".into(),
                            },
                        );
                    } else {
                        report.outcomes.insert(iface, IfaceReconcileOutcome::ConfirmedGone);
                    }
                    continue;
                }
                Err(err) => {
                    report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                    continue;
                }
            };

            let id = IfaceIdentity { name: iface.clone(), index: dev.index };
            match qdisc::reconcile_iface_with_client(&self.netlink, &id, plan).await {
                Ok(ReconcileOutcome::Applied { chains }) => {
                    report.outcomes.insert(
                        iface,
                        IfaceReconcileOutcome::Applied { ifindex: dev.index, chains },
                    );
                }
                Ok(ReconcileOutcome::Removed) => {
                    report
                        .outcomes
                        .insert(iface, IfaceReconcileOutcome::Removed { ifindex: dev.index });
                }
                Ok(ReconcileOutcome::ConfirmedGone) => {
                    report.outcomes.insert(iface, IfaceReconcileOutcome::ConfirmedGone);
                }
                Err(err) => {
                    report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                }
            }
        }

        report
    }
}

#[async_trait::async_trait]
impl WanShaperDataplane for TcShaperDataplane {
    fn supports_authoritative_report(&self) -> bool {
        true
    }

    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        self.apply_report_with_retirements(plans, &[]).await.errors()
    }

    async fn teardown_all(&self) -> Vec<(String, String)> {
        self.apply_report_with_retirements(&[], &[]).await.errors()
    }

    async fn reconcile_report(&self, plans: &[IfaceShaperPlan]) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(plans, &[]).await)
    }

    async fn reconcile_report_with_retirements(
        &self,
        plans: &[IfaceShaperPlan],
        retire_ifaces: &[String],
    ) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(plans, retire_ifaces).await)
    }

    async fn teardown_all_report(&self) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(&[], &[]).await)
    }

    async fn teardown_all_report_with_retirements(
        &self,
        retire_ifaces: &[String],
    ) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(&[], retire_ifaces).await)
    }

    async fn preflight(&self) -> Result<(), String> {
        TcShaperDataplane::preflight(self).await
    }
}
