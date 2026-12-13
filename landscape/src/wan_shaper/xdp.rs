//! XDP `shaped_chains` coordinator wrapping an inner [`WanShaperDataplane`].
//!
//! Preserves conservative ordering:
//! 1. Enable `shaped_chains[chain]` BEFORE installing TC qdiscs so warm XDP
//!    cache hits immediately hand off QoS metadata to TC.
//! 2. Retire `shaped_chains[chain]` AFTER the inner dataplane authoritatively
//!    proves the chain's TC tree is gone.
//! 3. Retire interfaces independently so a failure on one WAN interface never
//!    permanently strands unrelated interfaces off the XDP fast path.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use landscape_ebpf::route_backbone::ShapedChains;
use tokio::sync::Mutex;

use super::{IfaceReconcileOutcome, ReconcileReport, TcShaperDataplane, WanShaperDataplane};
use crate::netlink::qdisc::IfaceShaperPlan;

trait ShapedChainSwitch: Send + Sync {
    fn set_chain(&self, chain: u16, enabled: bool) -> Result<(), String>;
    fn set_fail_safe_all(&self, enabled: bool) -> Result<(), String>;
}

impl ShapedChainSwitch for ShapedChains {
    fn set_chain(&self, chain: u16, enabled: bool) -> Result<(), String> {
        self.set(chain, enabled).map_err(|e| e.to_string())
    }

    fn set_fail_safe_all(&self, enabled: bool) -> Result<(), String> {
        ShapedChains::set_fail_safe_all(self, enabled);
        Ok(())
    }
}

#[derive(Default)]
struct XdpShaperState {
    /// Active interfaces per WAN chain (pre-published in `preseed` or established
    /// by a reconcile). The inner dataplane is authoritative about per-interface
    /// TC trees, so tracking membership is sufficient.
    active: HashMap<u16, HashSet<String>>,
}

struct XdpShaperInner<D, S> {
    inner: D,
    shaped: Arc<S>,
    state: Mutex<XdpShaperState>,
}

impl<D, S> XdpShaperInner<D, S>
where
    D: WanShaperDataplane,
    S: ShapedChainSwitch,
{
    fn new(inner: D, shaped: Arc<S>) -> Self {
        Self { inner, shaped, state: Mutex::default() }
    }

    /// Enable `shaped_chains` for every desired `(chain, iface)` pair before
    /// any TC install runs. If a map update fails mid-loop, roll back all
    /// chains enabled during THIS call; if rollback compensation itself fails,
    /// retain that chain in `active` (with an empty iface set) so subsequent
    /// retries cleanly disable the leftover kernel bit.
    fn enable_desired(
        &self,
        active: &mut HashMap<u16, HashSet<String>>,
        plans: &[IfaceShaperPlan],
    ) -> Result<HashSet<(u16, String)>, (String, String)> {
        let mut desired = HashSet::new();
        let mut newly_enabled_chains = Vec::new();
        let mut newly_added_pairs = Vec::new();

        for plan in plans {
            for link in &plan.links {
                let chain = link.chain_id;
                desired.insert((chain, plan.iface.clone()));
                if !active.contains_key(&chain) {
                    if let Err(err) = self.shaped.set_chain(chain, true) {
                        let mut comp_errors = Vec::new();
                        for (c, iface) in newly_added_pairs {
                            if let Some(ifaces) = active.get_mut(&c) {
                                ifaces.remove(&iface);
                            }
                        }
                        for prev_chain in newly_enabled_chains.into_iter().rev() {
                            if let Err(comp_err) = self.shaped.set_chain(prev_chain, false) {
                                // Keep `prev_chain -> {}` in `active` so the next retry
                                // loop disables the leaked bit cleanly.
                                active.insert(prev_chain, HashSet::new());
                                comp_errors.push(format!("chain {prev_chain}: {comp_err}"));
                            } else {
                                active.remove(&prev_chain);
                            }
                        }
                        let msg = if comp_errors.is_empty() {
                            err
                        } else {
                            format!(
                                "{err} (rollback disable failed and queued for retry: {})",
                                comp_errors.join("; ")
                            )
                        };
                        return Err((plan.iface.clone(), msg));
                    }
                    newly_enabled_chains.push(chain);
                }
                let ifaces = active.entry(chain).or_default();
                if ifaces.insert(plan.iface.clone()) {
                    newly_added_pairs.push((chain, plan.iface.clone()));
                }
            }
        }
        Ok(desired)
    }

    async fn preseed(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        let mut state = self.state.lock().await;
        match self.enable_desired(&mut state.active, plans) {
            Ok(_) => Vec::new(),
            Err((iface, err)) => vec![(iface, err)],
        }
    }

    async fn set_fail_safe_handoff(&self, enabled: bool) -> Result<(), String> {
        let _state = self.state.lock().await;
        self.shaped.set_fail_safe_all(enabled)
    }

    async fn apply(&self, plans: &[IfaceShaperPlan], shutdown: bool) -> ReconcileReport {
        let mut state = self.state.lock().await;
        let desired = match self.enable_desired(&mut state.active, plans) {
            Ok(desired) => desired,
            Err((iface, err)) => {
                let mut report = ReconcileReport::default();
                report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                return report;
            }
        };

        let mut retiring_by_iface: BTreeMap<String, HashSet<u16>> = BTreeMap::new();
        for (&chain, ifaces) in state.active.iter() {
            for iface in ifaces {
                if !desired.contains(&(chain, iface.clone())) {
                    retiring_by_iface.entry(iface.clone()).or_default().insert(chain);
                }
            }
        }
        let retire_ifaces: Vec<String> = retiring_by_iface.keys().cloned().collect();

        let inner_report = if shutdown {
            self.inner.teardown_all_report_with_retirements(&retire_ifaces).await
        } else {
            self.inner.reconcile_report_with_retirements(plans, &retire_ifaces).await
        };
        let mut report = inner_report.unwrap_or_else(|| {
            ReconcileReport::with_global_error(
                "authoritative dataplane unexpectedly returned None report",
            )
        });
        if report.global_error.is_some() {
            return report;
        }

        let mut retire_confirmed: HashMap<(u16, String), bool> = HashMap::new();
        for (iface, retiring_chains) in &retiring_by_iface {
            match report.outcomes.get(iface) {
                Some(IfaceReconcileOutcome::Removed { .. })
                | Some(IfaceReconcileOutcome::ConfirmedGone) => {
                    for &chain in retiring_chains {
                        retire_confirmed.insert((chain, iface.clone()), true);
                    }
                }
                Some(IfaceReconcileOutcome::Applied { chains, .. }) => {
                    for &chain in retiring_chains {
                        if !chains.contains(&chain) {
                            retire_confirmed.insert((chain, iface.clone()), true);
                        }
                    }
                }
                Some(IfaceReconcileOutcome::Deferred { .. })
                | Some(IfaceReconcileOutcome::Failed { .. })
                | None => {}
            }
        }

        let mut switch_errors = Vec::new();
        state.active.retain(|chain, ifaces| {
            ifaces.retain(|iface| {
                desired.contains(&(*chain, iface.clone()))
                    || !retire_confirmed.get(&(*chain, iface.clone())).copied().unwrap_or(false)
            });
            if !ifaces.is_empty() {
                return true;
            }
            if let Err(err) = self.shaped.set_chain(*chain, false) {
                switch_errors.push((format!("chain {chain}"), err));
                return true;
            }
            false
        });
        for (target, err) in switch_errors {
            report.outcomes.insert(target, IfaceReconcileOutcome::Failed { error: err });
        }

        report
    }
}

/// Serialize XDP switch changes around the executor, including shutdown.
/// Keep all previous interfaces until their removal has been authoritatively confirmed.
pub struct XdpShaperDataplane(XdpShaperInner<TcShaperDataplane, ShapedChains>);

impl XdpShaperDataplane {
    pub fn new(inner: TcShaperDataplane, shaped: Arc<ShapedChains>) -> Self {
        Self(XdpShaperInner::new(inner, shaped))
    }
}

#[async_trait::async_trait]
impl WanShaperDataplane for XdpShaperDataplane {
    fn supports_authoritative_report(&self) -> bool {
        true
    }

    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        self.0.apply(plans, false).await.errors()
    }

    async fn teardown_all(&self) -> Vec<(String, String)> {
        self.0.apply(&[], true).await.errors()
    }

    async fn reconcile_report(&self, plans: &[IfaceShaperPlan]) -> Option<ReconcileReport> {
        Some(self.0.apply(plans, false).await)
    }

    async fn teardown_all_report(&self) -> Option<ReconcileReport> {
        Some(self.0.apply(&[], true).await)
    }

    async fn preseed_chains(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        self.0.preseed(plans).await
    }

    async fn preflight(&self) -> Result<(), String> {
        self.0.inner.preflight().await
    }

    async fn set_fail_safe_handoff(&self, enabled: bool) -> Result<(), String> {
        self.0.set_fail_safe_handoff(enabled).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::qdisc::LinkShaperSpec;
    use landscape_common::domain::wan::shaper::DiffservMode;
    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct MockSwitch {
        events: StdMutex<Vec<(u16, bool)>>,
        fail_safe_events: StdMutex<Vec<bool>>,
        fail_on_enable: StdMutex<HashSet<u16>>,
        fail_on_disable: StdMutex<HashSet<u16>>,
    }

    impl ShapedChainSwitch for MockSwitch {
        fn set_chain(&self, chain: u16, enabled: bool) -> Result<(), String> {
            if enabled && self.fail_on_enable.lock().unwrap().contains(&chain) {
                return Err(format!("injected bpf map enable failure for chain {chain}"));
            }
            if !enabled && self.fail_on_disable.lock().unwrap().contains(&chain) {
                return Err(format!("injected bpf map disable failure for chain {chain}"));
            }
            self.events.lock().unwrap().push((chain, enabled));
            Ok(())
        }

        fn set_fail_safe_all(&self, enabled: bool) -> Result<(), String> {
            self.fail_safe_events.lock().unwrap().push(enabled);
            Ok(())
        }
    }

    #[derive(Default)]
    struct AuthoritativeMockDataplane {
        next_reports: StdMutex<VecDeque<ReconcileReport>>,
        seen_retire_ifaces: StdMutex<Vec<Vec<String>>>,
    }

    impl AuthoritativeMockDataplane {
        fn push(&self, report: ReconcileReport) {
            self.next_reports.lock().unwrap().push_back(report);
        }
    }

    #[async_trait::async_trait]
    impl WanShaperDataplane for AuthoritativeMockDataplane {
        fn supports_authoritative_report(&self) -> bool {
            true
        }

        async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
            self.reconcile_report(plans).await.unwrap_or_default().errors()
        }

        async fn teardown_all(&self) -> Vec<(String, String)> {
            self.teardown_all_report().await.unwrap_or_default().errors()
        }

        async fn reconcile_report(&self, _plans: &[IfaceShaperPlan]) -> Option<ReconcileReport> {
            Some(self.next_reports.lock().unwrap().pop_front().unwrap_or_default())
        }

        async fn teardown_all_report(&self) -> Option<ReconcileReport> {
            Some(self.next_reports.lock().unwrap().pop_front().unwrap_or_default())
        }

        async fn reconcile_report_with_retirements(
            &self,
            plans: &[IfaceShaperPlan],
            retire_ifaces: &[String],
        ) -> Option<ReconcileReport> {
            self.seen_retire_ifaces.lock().unwrap().push(retire_ifaces.to_vec());
            self.reconcile_report(plans).await
        }

        async fn teardown_all_report_with_retirements(
            &self,
            retire_ifaces: &[String],
        ) -> Option<ReconcileReport> {
            self.seen_retire_ifaces.lock().unwrap().push(retire_ifaces.to_vec());
            self.teardown_all_report().await
        }
    }

    fn iface_plan(iface: &str, chains: &[u16]) -> IfaceShaperPlan {
        IfaceShaperPlan {
            iface: iface.to_string(),
            aggregate_kbps: 100_000,
            links: chains
                .iter()
                .map(|&chain_id| LinkShaperSpec {
                    chain_id,
                    egress_kbps: 50_000,
                    overhead: 18,
                    mpu: 84,
                    diffserv: DiffservMode::Diffserv4,
                    ack_filter: false,
                    wash: false,
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn p0_316_01_and_p1_316_04_authoritative_per_iface_retirement_under_partial_failure() {
        let switch = Arc::new(MockSwitch::default());
        let inner = AuthoritativeMockDataplane::default();
        let mut r1 = ReconcileReport::default();
        r1.outcomes
            .insert("eth0".into(), IfaceReconcileOutcome::Applied { ifindex: 10, chains: vec![3] });
        r1.outcomes
            .insert("eth1".into(), IfaceReconcileOutcome::Applied { ifindex: 11, chains: vec![4] });
        inner.push(r1);

        let mut r2 = ReconcileReport::default();
        r2.outcomes.insert("eth0".into(), IfaceReconcileOutcome::Removed { ifindex: 10 });
        r2.outcomes
            .insert("eth1".into(), IfaceReconcileOutcome::Failed { error: "tc busy".into() });
        r2.outcomes
            .insert("eth2".into(), IfaceReconcileOutcome::Applied { ifindex: 12, chains: vec![5] });
        inner.push(r2);

        let dp = XdpShaperInner::new(inner, switch.clone());
        assert!(
            dp.apply(&[iface_plan("eth0", &[3]), iface_plan("eth1", &[4])], false).await.is_ok()
        );

        let rep2 = dp.apply(&[iface_plan("eth2", &[5])], false).await;
        assert!(!rep2.is_ok(), "eth1 error must still be reported");
        let events = switch.events.lock().unwrap().clone();
        assert!(events.contains(&(3, false)), "eth0 chain 3 must retire despite eth1 failure");
        assert!(!events.contains(&(4, false)), "failed eth1 chain 4 must stay shaped");
        assert!(events.contains(&(5, true)), "new eth2 chain 5 must be shaped");
    }

    #[tokio::test]
    async fn authoritative_multi_chain_iface_retires_only_pruned_chain() {
        let switch = Arc::new(MockSwitch::default());
        let inner = AuthoritativeMockDataplane::default();
        let mut r1 = ReconcileReport::default();
        r1.outcomes.insert(
            "eth0".into(),
            IfaceReconcileOutcome::Applied { ifindex: 10, chains: vec![3, 4] },
        );
        inner.push(r1);

        let mut r2 = ReconcileReport::default();
        r2.outcomes
            .insert("eth0".into(), IfaceReconcileOutcome::Applied { ifindex: 10, chains: vec![4] });
        inner.push(r2);

        let dp = XdpShaperInner::new(inner, switch.clone());
        assert!(dp.apply(&[iface_plan("eth0", &[3, 4])], false).await.is_ok());
        assert!(dp.apply(&[iface_plan("eth0", &[4])], false).await.is_ok());

        let events = switch.events.lock().unwrap().clone();
        assert!(events.contains(&(3, false)), "pruned chain 3 must retire");
        assert!(!events.contains(&(4, false)), "kept chain 4 must stay shaped");
    }

    #[tokio::test]
    async fn same_chain_migration_a_to_b_never_disables_shaped_mid_flight() {
        let switch = Arc::new(MockSwitch::default());
        let inner = AuthoritativeMockDataplane::default();
        let mut r1 = ReconcileReport::default();
        r1.outcomes
            .insert("eth0".into(), IfaceReconcileOutcome::Applied { ifindex: 10, chains: vec![7] });
        inner.push(r1);
        let mut r2 = ReconcileReport::default();
        r2.outcomes.insert("eth0".into(), IfaceReconcileOutcome::Removed { ifindex: 10 });
        r2.outcomes
            .insert("eth1".into(), IfaceReconcileOutcome::Applied { ifindex: 11, chains: vec![7] });
        inner.push(r2);

        let dp = XdpShaperInner::new(inner, switch.clone());
        assert!(dp.apply(&[iface_plan("eth0", &[7])], false).await.is_ok());
        assert!(dp.apply(&[iface_plan("eth1", &[7])], false).await.is_ok());

        let events = switch.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![(7, true)],
            "chain 7 must stay enabled throughout A -> B migration"
        );
    }

    #[tokio::test]
    async fn p1_316_04_mid_loop_set_chain_failure_rolls_back_uncommitted_chains() {
        let switch = Arc::new(MockSwitch::default());
        switch.fail_on_enable.lock().unwrap().insert(4);
        let dp = XdpShaperInner::new(AuthoritativeMockDataplane::default(), switch.clone());

        let rep = dp.apply(&[iface_plan("eth0", &[3]), iface_plan("eth1", &[4])], false).await;
        assert!(!rep.is_ok());
        let events = switch.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![(3, true), (3, false)],
            "first chain enabled before second failed must be rolled back immediately"
        );
        assert!(dp.state.lock().await.active.is_empty(), "no orphan active entry may remain");
    }

    #[tokio::test]
    async fn p0_316_01_merged_prepublished_deferred_ppp_retires_cleanly_on_config_delete() {
        let switch = Arc::new(MockSwitch::default());
        let inner = AuthoritativeMockDataplane::default();

        let mut r1 = ReconcileReport::default();
        r1.outcomes.insert(
            "ppp0".into(),
            IfaceReconcileOutcome::Deferred { reason: "interface not present yet".into() },
        );
        inner.push(r1);

        let mut r2 = ReconcileReport::default();
        r2.outcomes.insert("ppp0".into(), IfaceReconcileOutcome::ConfirmedGone);
        inner.push(r2);

        let dp = XdpShaperInner::new(inner, switch.clone());
        assert!(dp.preseed(&[iface_plan("ppp0", &[9])]).await.is_empty());
        assert!(dp.apply(&[iface_plan("ppp0", &[9])], false).await.is_ok());
        assert!(dp.apply(&[], false).await.is_ok());

        let retired_args = dp.inner.seen_retire_ifaces.lock().unwrap().clone();
        assert_eq!(retired_args, vec![Vec::<String>::new(), vec!["ppp0".to_string()]]);
        assert_eq!(
            *switch.events.lock().unwrap(),
            vec![(9, true), (9, false)],
            "never-appeared deferred ppp0 must retire cleanly when config is deleted"
        );
        assert!(dp.state.lock().await.active.is_empty());
    }

    #[tokio::test]
    async fn p1_316_04_compensation_disable_failure_is_retained_and_recovered_on_retry() {
        let switch = Arc::new(MockSwitch::default());
        switch.fail_on_enable.lock().unwrap().insert(4);
        switch.fail_on_disable.lock().unwrap().insert(3);
        let dp = XdpShaperInner::new(AuthoritativeMockDataplane::default(), switch.clone());

        let rep1 = dp.apply(&[iface_plan("eth0", &[3]), iface_plan("eth1", &[4])], false).await;
        assert!(!rep1.is_ok());
        assert!(
            dp.state.lock().await.active.contains_key(&3),
            "failed compensation disable must keep chain 3 tracked for retry"
        );

        switch.fail_on_disable.lock().unwrap().remove(&3);
        let rep2 = dp.apply(&[], false).await;
        assert!(rep2.is_ok());
        assert!(dp.state.lock().await.active.is_empty());
        assert_eq!(*switch.events.lock().unwrap(), vec![(3, true), (3, false)]);
    }

    async fn tc_show_json(
        kind: &str,
        iface: &str,
        parent: Option<&str>,
    ) -> Result<Vec<serde_json::Value>, String> {
        let mut args = vec!["-j", kind, "show", "dev", iface];
        if let Some(p) = parent {
            args.extend(["parent", p]);
        }
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::process::Command::new("tc").args(&args).kill_on_drop(true).output(),
        )
        .await
        .map_err(|_| format!("tc {} timed out", args.join(" ")))?
        .map_err(|e| format!("spawn tc failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "tc {} failed ({}): {}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid tc {kind} json: {e}"))
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN, BPF, and real kernel tc"]
    async fn kernel_xdp_shaper_full_lifecycle() {
        struct DummyGuard(String);
        impl Drop for DummyGuard {
            fn drop(&mut self) {
                let _ = std::process::Command::new("ip").args(["link", "del", &self.0]).status();
            }
        }

        let shaped = Arc::new(ShapedChains::new().expect("create ShapedChains BPF map"));
        let dp = XdpShaperDataplane::new(TcShaperDataplane::new(), shaped.clone());
        dp.preflight().await.expect("dataplane preflight");

        // 1) Preseed absent `ppp_absent` (chain 9) -> reconcile -> delete config -> retires!
        let absent_plan = iface_plan("ppp_absent9", &[9]);
        assert!(dp.preseed_chains(std::slice::from_ref(&absent_plan)).await.is_empty());
        assert!(shaped.is_enabled(9));
        let _ = dp.reconcile(std::slice::from_ref(&absent_plan)).await;
        assert!(shaped.is_enabled(9));
        let retire_errs = dp.reconcile(&[]).await;
        assert!(retire_errs.is_empty(), "absent ppp retire errors: {retire_errs:?}");
        assert!(!shaped.is_enabled(9), "absent ppp chain 9 must retire cleanly");
        assert_eq!(shaped.active_count(), 0);

        // 2) Create real dummy device A and drive unshaped -> shaped -> external leaf filter
        //    -> rename + same-name replacement device B protection -> clean teardown!
        let dev = format!("ldxdp{}", std::process::id());
        let renamed_dev = format!("{dev}r");
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "dev", &dev, "type", "dummy"])
                .status()
                .unwrap()
                .success()
        );
        let _g1 = DummyGuard(dev.clone());
        let _g2 = DummyGuard(renamed_dev.clone());
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "dev", &dev, "txqueuelen", "1000", "up"])
                .status()
                .unwrap()
                .success()
        );

        let plan10 = iface_plan(&dev, &[10]);
        assert!(!shaped.is_enabled(10));
        let apply_errs = dp.reconcile(std::slice::from_ref(&plan10)).await;
        assert!(apply_errs.is_empty(), "real kernel apply errors: {apply_errs:?}");
        assert!(shaped.is_enabled(10));
        assert_eq!(shaped.active_count(), 1);

        let qdiscs = tc_show_json("qdisc", &dev, None).await.unwrap();
        assert!(qdiscs.iter().any(|r| r["kind"] == "htb" && r["handle"] == "1:"));
        assert!(qdiscs.iter().any(|r| r["kind"] == "cake" && r["handle"] == "10a:"));

        // 3) Attach external u32 filter on CAKE leaf 10a:.
        //    Authoritative teardown MUST be refused, chain 10 stays enabled,
        //    AND the external filter remains intact!
        assert!(
            std::process::Command::new("tc")
                .args([
                    "filter", "add", "dev", &dev, "parent", "10a:", "protocol", "all", "pref", "5",
                    "u32", "match", "u32", "0", "0", "action", "pass",
                ])
                .status()
                .unwrap()
                .success()
        );
        let blocked_errs = dp.reconcile(&[]).await;
        assert!(
            !blocked_errs.is_empty(),
            "authoritative dataplane MUST refuse teardown when external leaf filter exists"
        );
        assert!(
            shaped.is_enabled(10),
            "failed teardown due to leaf filter MUST retain shaped_chains[10]"
        );
        let leaf_filters = tc_show_json("filter", &dev, Some("10a:")).await.unwrap();
        assert!(
            leaf_filters.iter().any(|r| r["pref"].as_u64() == Some(5)),
            "external u32 filter pref 5 on 10a: MUST remain intact after refused teardown"
        );
        assert!(
            std::process::Command::new("tc")
                .args(["filter", "del", "dev", &dev, "parent", "10a:", "pref", "5"])
                .status()
                .unwrap()
                .success()
        );
        let cleared = dp.reconcile(&[]).await;
        assert!(cleared.is_empty(), "teardown after clearing filter failed: {cleared:?}");
        assert!(!shaped.is_enabled(10));

        // 4) Re-install chain 10 on device A, rename A (`dev -> renamed_dev`), then create
        //    same-named replacement device B (`dev`) with a foreign root qdisc `7: fq`!
        //    MUST:
        //    - refuse teardown and keep `shaped_chains[10]` enabled while `renamed_dev` exists,
        //    - refuse re-apply onto replacement device B while `renamed_dev` exists,
        //    - leave replacement device B's foreign `7: fq` root qdisc 100% untouched throughout
        //      teardown, re-apply, AND final post-delete teardown!
        let re_errs = dp.reconcile(std::slice::from_ref(&plan10)).await;
        assert!(re_errs.is_empty(), "reinstall before rename test failed: {re_errs:?}");
        assert!(shaped.is_enabled(10));

        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "dev", &dev, "down"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "dev", &dev, "name", &renamed_dev])
                .status()
                .unwrap()
                .success()
        );

        // Create same-named replacement device B with foreign root qdisc `7: fq`.
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "dev", &dev, "type", "dummy"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "dev", &dev, "up"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("tc")
                .args(["qdisc", "replace", "dev", &dev, "root", "handle", "7:", "fq"])
                .status()
                .unwrap()
                .success()
        );

        let assert_foreign_fq_intact = |stage: &'static str| {
            let dev_clone = dev.clone();
            async move {
                let qs = tc_show_json("qdisc", &dev_clone, None).await.unwrap();
                assert!(
                    qs.iter()
                        .any(|r| r["root"] == true && r["kind"] == "fq" && r["handle"] == "7:"),
                    "replacement device B foreign root qdisc 7: fq was clobbered during {stage}: {qs:?}"
                );
            }
        };

        let rename_errs = dp.reconcile(&[]).await;
        assert!(
            !rename_errs.is_empty(),
            "teardown with renamed A and replacement B MUST fail and refuse retirement"
        );
        assert!(
            shaped.is_enabled(10),
            "shaped_chains[10] must stay enabled while renamed device A still holds qdisc"
        );
        assert_foreign_fq_intact("teardown with live renamed A").await;

        let reapply_errs = dp.reconcile(std::slice::from_ref(&plan10)).await;
        assert!(
            !reapply_errs.is_empty(),
            "re-apply with renamed A and replacement B MUST fail without touching B"
        );
        assert!(shaped.is_enabled(10));
        assert_foreign_fq_intact("re-apply with live renamed A").await;

        // Delete renamed device A -> original ifindex is genuinely ENODEV!
        // Final teardown MUST retire chain 10 cleanly AND STILL leave device B's `7: fq` untouched!
        assert!(
            std::process::Command::new("ip")
                .args(["link", "del", "dev", &renamed_dev])
                .status()
                .unwrap()
                .success()
        );
        let final_errs = dp.teardown_all().await;
        assert!(final_errs.is_empty(), "final teardown after delete failed: {final_errs:?}");
        assert!(!shaped.is_enabled(10));
        assert_eq!(shaped.active_count(), 0);
        assert_foreign_fq_intact("final teardown after old A deleted").await;

        // Release the first dataplane's instance lock before simulating a crash-restart.
        drop(dp);
        drop(shaped);

        // 5) Real-kernel crash-restart recovery test:
        //    Install chain 12 (writing real #315 receipt on disk), attach external u32
        //    filter on CAKE leaf 10c:, then drop the first dataplane & ShapedChains to
        //    simulate abnormal restart with DB now empty (shaper disabled!).
        //    New `WanShaperService::preseed_shaped()` MUST arm `fail_safe_all = true`;
        //    initial `reconcile_once()` MUST fail teardown and KEEP `fail_safe_all = true`;
        //    after removing the external filter, `reconcile_once()` deletes residual tree
        //    and clears `fail_safe_all = false` with `active_count == 0`!
        let devr4 = format!("ldr4{}", std::process::id());
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "dev", &devr4, "type", "dummy"])
                .status()
                .unwrap()
                .success()
        );
        let _gr4 = DummyGuard(devr4.clone());
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "dev", &devr4, "txqueuelen", "1000", "up"])
                .status()
                .unwrap()
                .success()
        );

        let plan12 = iface_plan(&devr4, &[12]);
        {
            let shaped_old = Arc::new(ShapedChains::new().expect("old ShapedChains"));
            let dp_old = XdpShaperDataplane::new(TcShaperDataplane::new(), shaped_old);
            let errs = dp_old.reconcile(std::slice::from_ref(&plan12)).await;
            assert!(errs.is_empty(), "pre-crash chain 12 install failed: {errs:?}");
            assert!(
                std::process::Command::new("tc")
                    .args([
                        "filter", "add", "dev", &devr4, "parent", "10c:", "protocol", "all",
                        "pref", "5", "u32", "match", "u32", "0", "0", "action", "pass",
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
            // Drop `dp_old` & `shaped_old` WITHOUT teardown -> simulates crash!
        }

        // Fresh restart: empty DB (chain 12 disabled), fresh ShapedChains & dataplane!
        let shaped_new = Arc::new(ShapedChains::new().expect("restarted ShapedChains"));
        let dp_new =
            Arc::new(XdpShaperDataplane::new(TcShaperDataplane::new(), shaped_new.clone()));
        let empty_db =
            landscape_database::provider::LandscapeDBServiceProvider::mem_test_db().await;
        let service = super::super::WanShaperService::new(empty_db, dp_new);

        let pre_errs = service.preseed_shaped().await;
        assert!(pre_errs.is_empty(), "restart preseed on empty DB failed: {pre_errs:?}");
        assert!(
            shaped_new.is_fail_safe_all(),
            "restart preseed MUST arm fail_safe_all before LAN XDP attaches"
        );
        assert!(shaped_new.active_count() >= 1);

        let init_errs = service.reconcile_once().await;
        assert!(
            !init_errs.is_empty(),
            "initial reconcile MUST fail teardown when external filter blocks residual chain 12"
        );
        assert!(
            shaped_new.is_fail_safe_all(),
            "fail_safe_all MUST stay armed while residual kernel tree teardown fails"
        );

        // Clear external blocker -> next reconcile removes residual tree and disarms fail-safe!
        assert!(
            std::process::Command::new("tc")
                .args(["filter", "del", "dev", &devr4, "parent", "10c:", "pref", "5"])
                .status()
                .unwrap()
                .success()
        );
        let clear_errs = service.reconcile_once().await;
        assert!(clear_errs.is_empty(), "recovery reconcile failed: {clear_errs:?}");
        assert!(!shaped_new.is_fail_safe_all(), "fail_safe_all must disarm after clean recovery");
        assert_eq!(shaped_new.active_count(), 0);
        let qs_after = tc_show_json("qdisc", &devr4, None).await.unwrap();
        assert!(
            !qs_after.iter().any(|r| r["kind"] == "htb" && r["handle"] == "1:"),
            "residual HTB 1: must be gone after recovery: {qs_after:?}"
        );
    }
}
