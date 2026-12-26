//! WAN egress shaper service layer.
//!
//! * [`WanShaperDataplane`] — the executor abstraction (implemented by
//!   [`TcShaperDataplane`]); it only turns per-iface plans into kernel state.
//! * [`WanShaperService`] — the entry point: reads the shaper + WAN link
//!   stores, builds per-iface plans, and drives the dataplane.
//!
//! The webserver pre-publishes shaped chains via
//! [`WanShaperService::preseed_shaped`] before LAN XDP hooks attach, reconciles
//! at boot and on iface-up or config-write events (with bounded background
//! retry on transient failures), and drains the observer before tearing down
//! the tree at shutdown.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::ServiceConfigError;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::domain::wan::link::WanLinkConfig;
use landscape_common::domain::wan::shaper::WanLinkShaperConfig;
use landscape_common::domain::wan::shaper::error::WanShaperConfigError;
use landscape_common::event::hub::IfaceEventReader;
use landscape_common::event::hub::iface::IfaceObserverAction;
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::wan_link::repository::WanLinkRepository;
use landscape_database::wan_link_shaper::repository::WanLinkShaperRepository;
use tokio::sync::{Mutex, Notify, broadcast};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::netlink::qdisc::{self, IfaceShaperPlan, LinkShaperSpec};

mod tc;
mod xdp;
pub use tc::TcShaperDataplane;
pub use xdp::XdpShaperDataplane;

/// Build the desired per-iface plans. Disabled shapers, shapers whose link is
/// missing, and links without an assigned chain id are skipped.
pub fn build_iface_plans(
    shapers: &[WanLinkShaperConfig],
    links: &[WanLinkConfig],
) -> Vec<IfaceShaperPlan> {
    let by_id: std::collections::HashMap<_, _> = links.iter().map(|l| (l.id, l)).collect();
    let mut plans: std::collections::BTreeMap<String, IfaceShaperPlan> =
        std::collections::BTreeMap::new();

    for shaper in shapers.iter().filter(|s| s.enable && s.egress_kbps > 0) {
        let Some(link) = by_id.get(&shaper.link_id) else {
            continue;
        };
        if link.link_chain_id == 0 {
            continue;
        }
        // Shape the device packets actually egress from: the pppX device for
        // pppd links, the attach iface otherwise.
        let egress_iface = link.section_iface_name();
        if egress_iface.is_empty() {
            continue;
        }
        let (derived_overhead, derived_mpu) =
            qdisc::derive_overhead_mpu(&link.session.kind, &link.vlan);
        let spec = LinkShaperSpec {
            chain_id: link.link_chain_id,
            egress_kbps: shaper.egress_kbps,
            overhead: shaper.overhead.unwrap_or(derived_overhead),
            mpu: shaper.mpu.unwrap_or(derived_mpu),
            diffserv: shaper.diffserv,
            ack_filter: shaper.ack_filter,
            wash: shaper.wash,
        };
        let plan = plans.entry(egress_iface.to_string()).or_insert_with(|| IfaceShaperPlan {
            iface: egress_iface.to_string(),
            aggregate_kbps: 0,
            links: Vec::new(),
        });
        plan.aggregate_kbps = plan.aggregate_kbps.saturating_add(shaper.egress_kbps);
        plan.links.push(spec);
    }

    for plan in plans.values_mut() {
        plan.links.sort_by_key(|l| l.chain_id);
    }
    plans.into_values().collect()
}

mod dataplane;
pub use dataplane::{IfaceReconcileOutcome, ReconcileReport, WanShaperDataplane};

impl WanShaperService {
    /// Run dataplane startup readiness checks (netlink TC support).
    pub async fn preflight(&self) -> Result<(), String> {
        self.dataplane.preflight().await
    }
}

/// Entry point that turns stored config into dataplane state.
#[derive(Clone)]
pub struct WanShaperService {
    shaper_store: WanLinkShaperRepository,
    link_store: WanLinkRepository,
    dataplane: Arc<dyn WanShaperDataplane>,
    gate: Arc<ReconcileGate>,
}

impl WanShaperService {
    pub fn new(db: LandscapeDBServiceProvider, dataplane: Arc<dyn WanShaperDataplane>) -> Self {
        Self {
            shaper_store: db.wan_link_shaper_store(),
            link_store: db.wan_link_store(),
            dataplane,
            gate: Arc::new(ReconcileGate::new()),
        }
    }

    async fn load_plans_locked(&self) -> Result<Vec<IfaceShaperPlan>, (String, String)> {
        #[cfg(test)]
        if self.gate.inject_db_error.load(Ordering::Acquire) {
            return Err(("wan-shaper".to_string(), "injected database read error".to_string()));
        }
        let shapers = self.shaper_store.list().await.map_err(|err| {
            tracing::error!(error = %err, "list wan link shapers failed");
            ("wan-shaper".to_string(), format!("list wan link shapers failed: {err}"))
        })?;
        let links = self.link_store.list().await.map_err(|err| {
            tracing::error!(error = %err, "list wan links failed");
            ("wan-shaper".to_string(), format!("list wan links failed: {err}"))
        })?;
        Ok(build_iface_plans(&shapers, &links))
    }

    /// Arm conservative startup fail-safe TC handoff and pre-publish desired
    /// shaped chains before LAN XDP hooks attach.
    ///
    /// Keeping `fail_safe_handoff` armed until the first clean
    /// [`Self::reconcile_once`] closes BOTH the DB-outage startup window AND
    /// the crash-restart window where a shaper was disabled in DB while its
    /// prior kernel tree has not yet been confirmed removed.
    pub async fn preseed_shaped(&self) -> Vec<(String, String)> {
        if self.gate.stopping.load(Ordering::Acquire) {
            return Vec::new();
        }
        let _guard = self.gate.lock.lock().await;
        if self.gate.stopping.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut errors = Vec::new();
        if let Err(fs_err) = self.dataplane.set_fail_safe_handoff(true).await {
            errors.push((
                "wan-shaper".to_string(),
                format!("enable startup fail-safe handoff failed: {fs_err}"),
            ));
        }
        match self.load_plans_locked().await {
            Ok(plans) => errors.extend(self.dataplane.preseed_chains(&plans).await),
            Err(err) => errors.push(err),
        }
        if !errors.is_empty() {
            self.gate.schedule_retry();
        }
        errors
    }

    /// Read shapers + WAN links, rebuild plans, and reconcile onto the kernel
    /// under a single serialization lock. Returns `(iface, error)` entries for
    /// both DB read failures and dataplane failures, and arms bounded
    /// background retry whenever any failure occurs.
    pub async fn reconcile_once(&self) -> Vec<(String, String)> {
        if self.gate.stopping.load(Ordering::Acquire) {
            return Vec::new();
        }
        let _guard = self.gate.lock.lock().await;
        if self.gate.stopping.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut errors = match self.load_plans_locked().await {
            Ok(plans) => self.dataplane.reconcile(&plans).await,
            Err(err) => vec![err],
        };
        if errors.is_empty()
            && let Err(fs_err) = self.dataplane.set_fail_safe_handoff(false).await
        {
            errors.push((
                "wan-shaper".to_string(),
                format!("clear fail-safe handoff failed: {fs_err}"),
            ));
        }
        if errors.is_empty() {
            self.gate.needs_retry.store(false, Ordering::Release);
        } else {
            self.gate.schedule_retry();
        }
        errors
    }

    /// Start the managed iface-up observer task with bounded steady-state
    /// retry recovery (for startup preseed/reconcile failures, config-write
    /// failures, and switch-compensation failures) and clean cancellation on
    /// [`Self::shutdown`].
    pub async fn start_iface_observer(&self, iface_events: IfaceEventReader) {
        const RETRY_DELAYS: &[Duration] = &[
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(30),
        ];
        self.start_iface_observer_with_delays(iface_events, RETRY_DELAYS).await;
    }

    async fn start_iface_observer_with_delays(
        &self,
        mut iface_events: IfaceEventReader,
        retry_delays: &'static [Duration],
    ) {
        let shaper = self.clone();
        let token = self.gate.shutdown_token.clone();
        let retry_notify = self.gate.retry_notify.clone();
        let handle = spawn_task(task_label::task::WAN_SHAPER_OBSERVER, async move {
            let mut retry_idx: Option<usize> =
                if shaper.gate.needs_retry.load(Ordering::Acquire) { Some(0) } else { None };
            loop {
                let trigger_reconcile = if let Some(idx) = retry_idx {
                    let delay = retry_delays[idx];
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = tokio::time::sleep(delay) => true,
                        recv = iface_events.recv() => match recv {
                            Ok(IfaceObserverAction::Up(_)) => {
                                retry_idx = None;
                                true
                            }
                            Ok(_) => false,
                            Err(broadcast::error::RecvError::Lagged(_)) => true,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                } else {
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = retry_notify.notified() => {
                            if shaper.gate.needs_retry.load(Ordering::Acquire) {
                                retry_idx = Some(0);
                            }
                            false
                        }
                        recv = iface_events.recv() => match recv {
                            Ok(IfaceObserverAction::Up(_)) => true,
                            Ok(_) => false,
                            Err(broadcast::error::RecvError::Lagged(_)) => true,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                };
                if !trigger_reconcile {
                    continue;
                }
                let errors = shaper.reconcile_once().await;
                if errors.is_empty() {
                    retry_idx = None;
                } else {
                    for (iface, error) in errors {
                        tracing::warn!(iface = %iface, error = %error, "wan shaper apply failed");
                    }
                    let next = match retry_idx {
                        None => 0,
                        Some(i) => (i + 1).min(retry_delays.len() - 1),
                    };
                    retry_idx = Some(next);
                }
            }
        });
        let prev = self.gate.observer_task.lock().await.replace(handle);
        if let Some(old) = prev {
            old.abort();
        }
    }

    /// Permanently stop new reconciles, cancel and drain the iface observer,
    /// wait for any in-flight reconcile to complete, and tear down all shaper state.
    pub async fn shutdown(&self) -> Vec<(String, String)> {
        self.gate.stopping.store(true, Ordering::Release);
        self.gate.shutdown_token.cancel();

        let observer = self.gate.observer_task.lock().await.take();
        if let Some(handle) = observer {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }

        let _guard = self.gate.lock.lock().await;
        let errors = self.dataplane.teardown_all().await;
        if errors.is_empty() {
            let _ = self.dataplane.set_fail_safe_handoff(false).await;
        }
        errors
    }

    async fn reconcile_and_log(&self, reason: &str) {
        for (iface, error) in self.reconcile_once().await {
            tracing::warn!(iface = %iface, error = %error, reason, "wan shaper apply failed");
        }
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for WanShaperService {
    type Id = Uuid;
    type Config = WanLinkShaperConfig;
    type Store = WanLinkShaperRepository;

    fn get_store(&self) -> &Self::Store {
        &self.shaper_store
    }

    fn not_found(id: Self::Id) -> ServiceConfigError {
        WanShaperConfigError::NotFound(id).into()
    }

    /// The shaper is a single reconciler over the whole set, so any persisted
    /// write re-reads all rows and re-applies the tc tree.
    async fn notify_changed(&self, _changes: Vec<Change<Self::Config>>) {
        self.reconcile_and_log("shaper change").await;
    }

    async fn notify_deleted(&self, _old: Self::Config) {
        self.reconcile_and_log("shaper delete").await;
    }
}

/// Shared serialization gate and lifecycle state for [`WanShaperService`].
/// Serializes DB reads + plan construction + dataplane application so stale
/// snapshots can never overwrite newer writes, and guarantees shutdown stops
/// observers and drains in-flight reconciles before tearing down kernel state.
struct ReconcileGate {
    lock: Mutex<()>,
    stopping: AtomicBool,
    needs_retry: AtomicBool,
    retry_notify: Arc<Notify>,
    shutdown_token: CancellationToken,
    observer_task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    inject_db_error: AtomicBool,
}

impl ReconcileGate {
    fn new() -> Self {
        Self {
            lock: Mutex::new(()),
            stopping: AtomicBool::new(false),
            needs_retry: AtomicBool::new(false),
            retry_notify: Arc::new(Notify::new()),
            shutdown_token: CancellationToken::new(),
            observer_task: Mutex::new(None),
            #[cfg(test)]
            inject_db_error: AtomicBool::new(false),
        }
    }

    fn schedule_retry(&self) {
        self.needs_retry.store(true, Ordering::Release);
        self.retry_notify.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::wan::link::{WanLinkKind, WanLinkVlanConfig};
    use landscape_common::domain::wan::shaper::DiffservMode;
    use std::sync::Mutex as StdMutex;
    use uuid::Uuid;

    fn link(
        id: Uuid,
        iface: &str,
        chain: u16,
        kind: WanLinkKind,
        vlan: WanLinkVlanConfig,
    ) -> WanLinkConfig {
        WanLinkConfig {
            id,
            name: String::new(),
            attach_iface_name: iface.to_string(),
            link_chain_id: chain,
            session: landscape_common::domain::wan::link::WanSessionConfig {
                kind,
                ..Default::default()
            },
            vlan,
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
            portal: Default::default(),
            update_at: 0.0,
        }
    }

    fn shaper(link_id: Uuid, enable: bool, kbps: u32) -> WanLinkShaperConfig {
        WanLinkShaperConfig {
            id: Uuid::new_v4(),
            link_id,
            name: String::new(),
            remark: String::new(),
            enable,
            egress_kbps: kbps,
            overhead: None,
            mpu: None,
            diffserv: DiffservMode::Diffserv4,
            ack_filter: false,
            wash: false,
            update_at: 0.0,
        }
    }

    #[test]
    fn groups_links_by_iface_and_sums_aggregate() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let links = vec![
            link(a, "eth0", 3, WanLinkKind::Ethernet, WanLinkVlanConfig::None),
            link(b, "eth0", 4, WanLinkKind::Ethernet, WanLinkVlanConfig::None),
        ];
        let shapers = vec![shaper(a, true, 50_000), shaper(b, true, 100_000)];

        let plans = build_iface_plans(&shapers, &links);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].iface, "eth0");
        assert_eq!(plans[0].aggregate_kbps, 150_000);
        assert_eq!(plans[0].links.len(), 2);
    }

    #[test]
    fn derives_overhead_from_link_kind_and_vlan() {
        let a = Uuid::new_v4();
        let links = vec![link(
            a,
            "eth0",
            5,
            WanLinkKind::PppoeNative {
                username: String::new(),
                password: String::new(),
                requested_mru: 1492,
                ac_name: None,
                lcp_echo_interval: None,
                redial_backoff_base_secs: None,
            },
            WanLinkVlanConfig::Single { vid: 10, pcp: 0 },
        )];
        let plans = build_iface_plans(&[shaper(a, true, 100_000)], &links);
        assert_eq!(plans[0].links[0].overhead, 38);
        assert_eq!(plans[0].links[0].mpu, 84);
    }

    #[test]
    fn pppd_links_shape_the_ppp_device() {
        let a = Uuid::new_v4();
        let links = vec![link(
            a,
            "eth0",
            6,
            WanLinkKind::Pppd {
                ppp_iface_name: "ppp0".into(),
                peer_id: String::new(),
                password: String::new(),
                ac: None,
                plugin: Default::default(),
            },
            WanLinkVlanConfig::None,
        )];
        let plans = build_iface_plans(&[shaper(a, true, 80_000)], &links);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].iface, "ppp0");
    }

    #[test]
    fn skips_disabled_unknown_and_unassigned() {
        let a = Uuid::new_v4();
        let links = vec![link(a, "eth0", 0, WanLinkKind::Ethernet, WanLinkVlanConfig::None)];
        assert!(build_iface_plans(&[shaper(a, false, 100_000)], &links).is_empty());
        assert!(build_iface_plans(&[shaper(a, true, 100_000)], &links).is_empty());
        let links2 = vec![link(a, "eth0", 3, WanLinkKind::Ethernet, WanLinkVlanConfig::None)];
        assert!(build_iface_plans(&[shaper(Uuid::new_v4(), true, 100_000)], &links2).is_empty());
    }

    #[derive(Default)]
    struct MockDataplane {
        seen: StdMutex<Vec<IfaceShaperPlan>>,
        torn_down: StdMutex<bool>,
    }

    #[async_trait::async_trait]
    impl WanShaperDataplane for MockDataplane {
        async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
            *self.seen.lock().unwrap() = plans.to_vec();
            Vec::new()
        }
        async fn teardown_all(&self) -> Vec<(String, String)> {
            *self.torn_down.lock().unwrap() = true;
            Vec::new()
        }
    }

    #[tokio::test]
    async fn service_reads_stores_and_drives_dataplane() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let link_id = Uuid::new_v4();
        // Blind upsert: `before_save` still assigns a chain id.
        db.wan_link_store()
            .upsert_unchecked(link(
                link_id,
                "eth0",
                0,
                WanLinkKind::Ethernet,
                WanLinkVlanConfig::None,
            ))
            .await
            .unwrap();
        db.wan_link_shaper_store().upsert_unchecked(shaper(link_id, true, 100_000)).await.unwrap();

        let mock = Arc::new(MockDataplane::default());
        let service = WanShaperService::new(db, mock.clone());
        assert!(service.reconcile_once().await.is_empty());

        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].iface, "eth0");
        assert_eq!(seen[0].links.len(), 1);
        assert_eq!(seen[0].links[0].egress_kbps, 100_000);
        assert_ne!(seen[0].links[0].chain_id, 0);
    }

    #[tokio::test]
    async fn p0_316_02_service_serializes_reconcile_and_blocks_post_shutdown_reinstall() {
        use tokio::sync::Notify;

        struct BlockingDataplane {
            entered: Arc<Notify>,
            release: Arc<Notify>,
            history: StdMutex<Vec<Vec<u32>>>,
            preseeded: StdMutex<Vec<Vec<u16>>>,
            torn_down: StdMutex<usize>,
        }

        #[async_trait::async_trait]
        impl WanShaperDataplane for BlockingDataplane {
            async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
                let rates: Vec<u32> =
                    plans.iter().flat_map(|p| p.links.iter().map(|l| l.egress_kbps)).collect();
                let first = {
                    let mut h = self.history.lock().unwrap();
                    h.push(rates);
                    h.len() == 1
                };
                if first {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Vec::new()
            }

            async fn teardown_all(&self) -> Vec<(String, String)> {
                *self.torn_down.lock().unwrap() += 1;
                Vec::new()
            }

            async fn preseed_chains(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
                let chains: Vec<u16> =
                    plans.iter().flat_map(|p| p.links.iter().map(|l| l.chain_id)).collect();
                self.preseeded.lock().unwrap().push(chains);
                Vec::new()
            }
        }

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let link_id = Uuid::new_v4();
        db.wan_link_store()
            .upsert_unchecked(link(
                link_id,
                "eth0",
                0,
                WanLinkKind::Ethernet,
                WanLinkVlanConfig::None,
            ))
            .await
            .unwrap();
        let mut sh = shaper(link_id, true, 50_000);
        db.wan_link_shaper_store().upsert_unchecked(sh.clone()).await.unwrap();

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let dp = Arc::new(BlockingDataplane {
            entered: entered.clone(),
            release: release.clone(),
            history: StdMutex::default(),
            preseeded: StdMutex::default(),
            torn_down: StdMutex::default(),
        });
        let service = WanShaperService::new(db.clone(), dp.clone());

        // Preseed runs before XDP attach.
        assert!(service.preseed_shaped().await.is_empty());
        assert_eq!(dp.preseeded.lock().unwrap().len(), 1);

        // Start reconcile #1 (50_000 kbps), wait until it is inside dataplane under the lock.
        let svc1 = service.clone();
        let t1 = tokio::spawn(async move { svc1.reconcile_once().await });
        entered.notified().await;

        // Update DB to 200_000 kbps while reconcile #1 holds the lock, and kick off reconcile #2.
        sh.egress_kbps = 200_000;
        db.wan_link_shaper_store().upsert_unchecked(sh).await.unwrap();
        let svc2 = service.clone();
        let t2 = tokio::spawn(async move { svc2.reconcile_once().await });
        tokio::task::yield_now().await;

        // Release reconcile #1: reconcile #2 MUST read the newer DB snapshot AFTER #1 finishes!
        release.notify_one();
        assert!(t1.await.unwrap().is_empty());
        assert!(t2.await.unwrap().is_empty());
        assert_eq!(
            *dp.history.lock().unwrap(),
            vec![vec![50_000], vec![200_000]],
            "final applied snapshot must be the newest config, never overwritten by stale read"
        );

        // Start iface-up observer, then shut down: observer must exit and post-shutdown
        // reconcile_once must never reinstall the tree.
        let hub = landscape_common::event::hub::EventHub::new();
        let iface_tx = hub.iface_sender();
        let hub_handle = hub.spawn();
        service.start_iface_observer(hub_handle.subscribe_iface()).await;
        assert!(service.shutdown().await.is_empty());
        assert_eq!(*dp.torn_down.lock().unwrap(), 1);

        let _ = iface_tx.send(IfaceObserverAction::Up("eth0".into())).await;
        tokio::task::yield_now().await;
        assert!(service.reconcile_once().await.is_empty());
        assert_eq!(dp.history.lock().unwrap().len(), 2, "post-shutdown reconcile must be a no-op");
    }

    #[tokio::test]
    async fn p1_316_06_and_04_active_retry_recovers_preseed_startup_callback_and_sustained_failures()
     {
        use std::sync::atomic::AtomicUsize;

        struct FlakyDataplane {
            fail_preseed: AtomicBool,
            fail_reconcile_remaining: AtomicUsize,
            reconcile_calls: AtomicUsize,
            recovered: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl WanShaperDataplane for FlakyDataplane {
            async fn reconcile(&self, _plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
                self.reconcile_calls.fetch_add(1, Ordering::AcqRel);
                let prev = self.fail_reconcile_remaining.fetch_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |n| if n > 0 { Some(n - 1) } else { None },
                );
                if prev.is_ok() {
                    return vec![("eth0".to_string(), "transient tc failure".to_string())];
                }
                self.recovered.notify_one();
                Vec::new()
            }

            async fn teardown_all(&self) -> Vec<(String, String)> {
                Vec::new()
            }

            async fn preseed_chains(&self, _plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
                if self.fail_preseed.load(Ordering::Acquire) {
                    return vec![("eth0".to_string(), "transient preseed bpf error".to_string())];
                }
                Vec::new()
            }
        }

        const FAST_DELAYS: &[Duration] =
            &[Duration::from_millis(10), Duration::from_millis(10), Duration::from_millis(15)];

        // Case 1: Startup `preseed_shaped()` fails BEFORE observer starts -> observer
        // picks up `needs_retry` on startup and converges automatically.
        {
            let db = LandscapeDBServiceProvider::mem_test_db().await;
            let recovered = Arc::new(Notify::new());
            let dp = Arc::new(FlakyDataplane {
                fail_preseed: AtomicBool::new(true),
                fail_reconcile_remaining: AtomicUsize::new(0),
                reconcile_calls: AtomicUsize::new(0),
                recovered: recovered.clone(),
            });
            let service = WanShaperService::new(db, dp.clone());
            assert!(!service.preseed_shaped().await.is_empty());

            let hub = landscape_common::event::hub::EventHub::new();
            let hub_handle = hub.spawn();
            service
                .start_iface_observer_with_delays(hub_handle.subscribe_iface(), FAST_DELAYS)
                .await;
            tokio::time::timeout(Duration::from_secs(2), recovered.notified())
                .await
                .expect("observer must automatically recover after preseed failure");
            assert!(dp.reconcile_calls.load(Ordering::Acquire) >= 1);
            assert!(service.shutdown().await.is_empty());
        }

        // Case 2: Initial `reconcile_once()` fails AND stays failing for 5 consecutive
        // attempts (> 3 backoff steps) -> steady-state bounded retry NEVER gives up
        // permanently and converges on attempt 6!
        {
            let db = LandscapeDBServiceProvider::mem_test_db().await;
            let recovered = Arc::new(Notify::new());
            let dp = Arc::new(FlakyDataplane {
                fail_preseed: AtomicBool::new(false),
                fail_reconcile_remaining: AtomicUsize::new(5),
                reconcile_calls: AtomicUsize::new(0),
                recovered: recovered.clone(),
            });
            let service = WanShaperService::new(db, dp.clone());
            assert!(!service.reconcile_once().await.is_empty());

            let hub = landscape_common::event::hub::EventHub::new();
            let hub_handle = hub.spawn();
            service
                .start_iface_observer_with_delays(hub_handle.subscribe_iface(), FAST_DELAYS)
                .await;
            tokio::time::timeout(Duration::from_secs(2), recovered.notified())
                .await
                .expect("steady-state retry must recover even after >3 failures");
            assert_eq!(dp.reconcile_calls.load(Ordering::Acquire), 6);
            assert!(service.shutdown().await.is_empty());
        }

        // Case 3: Config write callback (`notify_changed` / `notify_deleted`) fails
        // while observer is idle -> `retry_notify` wakes observer to retry & recover!
        {
            let db = LandscapeDBServiceProvider::mem_test_db().await;
            let recovered = Arc::new(Notify::new());
            let dp = Arc::new(FlakyDataplane {
                fail_preseed: AtomicBool::new(false),
                fail_reconcile_remaining: AtomicUsize::new(0),
                reconcile_calls: AtomicUsize::new(0),
                recovered: recovered.clone(),
            });
            let service = WanShaperService::new(db, dp.clone());
            let hub = landscape_common::event::hub::EventHub::new();
            let hub_handle = hub.spawn();
            service
                .start_iface_observer_with_delays(hub_handle.subscribe_iface(), FAST_DELAYS)
                .await;
            tokio::task::yield_now().await;

            // Inject 2 transient failures right before a config write notification.
            dp.fail_reconcile_remaining.store(2, Ordering::Release);
            service.notify_changed(Vec::new()).await;
            tokio::time::timeout(Duration::from_secs(2), recovered.notified())
                .await
                .expect("observer must wake on notify_changed failure and recover");
            assert_eq!(dp.reconcile_calls.load(Ordering::Acquire), 3);

            // Also verify `notify_deleted` failure wakes observer and recovers.
            dp.fail_reconcile_remaining.store(1, Ordering::Release);
            service.notify_deleted(shaper(Uuid::new_v4(), true, 10_000)).await;
            tokio::time::timeout(Duration::from_secs(2), recovered.notified())
                .await
                .expect("observer must wake on notify_deleted failure and recover");
            assert_eq!(dp.reconcile_calls.load(Ordering::Acquire), 5);
            assert!(service.shutdown().await.is_empty());
        }
    }

    #[tokio::test]
    async fn p1_316_06_preseed_db_failure_arms_fail_safe_handoff_until_reconcile_recovers() {
        struct FailSafeTrackingDataplane {
            fail_safe: AtomicBool,
            history: StdMutex<Vec<bool>>,
            recovered: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl WanShaperDataplane for FailSafeTrackingDataplane {
            async fn reconcile(&self, _plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
                Vec::new()
            }

            async fn teardown_all(&self) -> Vec<(String, String)> {
                Vec::new()
            }

            async fn set_fail_safe_handoff(&self, enabled: bool) -> Result<(), String> {
                self.fail_safe.store(enabled, Ordering::Release);
                self.history.lock().unwrap().push(enabled);
                if !enabled {
                    self.recovered.notify_one();
                }
                Ok(())
            }
        }

        const FAST_DELAYS: &[Duration] = &[Duration::from_millis(10), Duration::from_millis(15)];

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let recovered = Arc::new(Notify::new());
        let dp = Arc::new(FailSafeTrackingDataplane {
            fail_safe: AtomicBool::new(false),
            history: StdMutex::default(),
            recovered: recovered.clone(),
        });
        let service = WanShaperService::new(db, dp.clone());

        // Simulate transient DB outage during startup preseed BEFORE LAN XDP attaches.
        service.gate.inject_db_error.store(true, Ordering::Release);
        let errs = service.preseed_shaped().await;
        assert!(!errs.is_empty(), "preseed must surface DB read failure");
        assert!(
            dp.fail_safe.load(Ordering::Acquire),
            "preseed DB failure must immediately arm conservative fail-safe TC handoff"
        );

        // Start observer while DB is still failing -> fail-safe stays armed.
        let hub = landscape_common::event::hub::EventHub::new();
        let hub_handle = hub.spawn();
        service.start_iface_observer_with_delays(hub_handle.subscribe_iface(), FAST_DELAYS).await;
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(
            dp.fail_safe.load(Ordering::Acquire),
            "fail-safe must remain armed while DB retries still fail"
        );

        // DB recovers -> background retry reconciles cleanly and disarms fail-safe!
        service.gate.inject_db_error.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), recovered.notified())
            .await
            .expect("observer must clear fail-safe after DB recovers");
        assert!(!dp.fail_safe.load(Ordering::Acquire));
        assert_eq!(*dp.history.lock().unwrap(), vec![true, false]);
        assert!(service.shutdown().await.is_empty());
    }

    #[tokio::test]
    async fn r4_316_04_restart_db_disabled_residual_teardown_failure_keeps_fail_safe_until_cleaned()
    {
        struct ResidualTeardownDataplane {
            fail_safe: AtomicBool,
            fail_teardown: AtomicBool,
            recovered: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl WanShaperDataplane for ResidualTeardownDataplane {
            async fn reconcile(&self, _plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
                if self.fail_teardown.load(Ordering::Acquire) {
                    return vec![(
                        "wan0".to_string(),
                        "external filter blocks residual tree teardown".to_string(),
                    )];
                }
                Vec::new()
            }

            async fn teardown_all(&self) -> Vec<(String, String)> {
                Vec::new()
            }

            async fn set_fail_safe_handoff(&self, enabled: bool) -> Result<(), String> {
                self.fail_safe.store(enabled, Ordering::Release);
                if !enabled {
                    self.recovered.notify_one();
                }
                Ok(())
            }
        }

        const FAST_DELAYS: &[Duration] = &[Duration::from_millis(10), Duration::from_millis(15)];

        // Empty DB: user disabled chain 10 before abnormal exit, while old kernel
        // tree remains installed and fails initial teardown!
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let recovered = Arc::new(Notify::new());
        let dp = Arc::new(ResidualTeardownDataplane {
            fail_safe: AtomicBool::new(false),
            fail_teardown: AtomicBool::new(true),
            recovered: recovered.clone(),
        });
        let service = WanShaperService::new(db, dp.clone());

        // 1) Preseed succeeds on empty DB, YET arms startup fail-safe before LAN XDP attaches!
        assert!(service.preseed_shaped().await.is_empty());
        assert!(
            dp.fail_safe.load(Ordering::Acquire),
            "startup preseed MUST keep fail-safe armed until initial reconcile confirms zero residual trees"
        );

        // 2) Initial reconcile tries to tear down residual kernel tree and FAILS ->
        //    fail-safe MUST stay armed (no XDP bypass of residual kernel tree!).
        let init_errs = service.reconcile_once().await;
        assert!(!init_errs.is_empty());
        assert!(
            dp.fail_safe.load(Ordering::Acquire),
            "fail-safe MUST remain armed while residual kernel tree teardown fails"
        );

        let hub = landscape_common::event::hub::EventHub::new();
        let hub_handle = hub.spawn();
        service.start_iface_observer_with_delays(hub_handle.subscribe_iface(), FAST_DELAYS).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(dp.fail_safe.load(Ordering::Acquire));

        // 3) External blocker removed -> background observer cleans residual tree and disarms fail-safe!
        dp.fail_teardown.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), recovered.notified())
            .await
            .expect("observer must clear fail-safe once residual teardown succeeds");
        assert!(!dp.fail_safe.load(Ordering::Acquire));
        assert!(service.shutdown().await.is_empty());
    }
}
