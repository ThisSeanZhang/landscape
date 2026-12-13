//! WAN egress shaper service layer.
//!
//! * [`WanShaperDataplane`] — the executor abstraction (implemented by
//!   [`TcShaperDataplane`]); it only turns per-iface plans into kernel state.
//! * [`WanShaperService`] — the entry point: reads the shaper + WAN link
//!   stores, builds per-iface plans, and drives the dataplane.
//!
//! The webserver calls [`WanShaperService::reconcile_once`] at boot and on
//! every iface-up event (a `pppX` device can appear after boot), and tears the
//! tree down at shutdown. Config-write hooks (shaper / WAN link changes) are
//! not wired yet because there is no shaper write API.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use landscape_common::database::ServiceConfigError;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::domain::wan::link::WanLinkConfig;
use landscape_common::domain::wan::shaper::WanLinkShaperConfig;
use landscape_common::domain::wan::shaper::error::WanShaperConfigError;
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::wan_link::repository::WanLinkRepository;
use landscape_database::wan_link_shaper::repository::WanLinkShaperRepository;
use landscape_ebpf::route_backbone::ShapedChains;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::netlink::qdisc::{self, IfaceShaperPlan, LinkShaperSpec};

mod tc;
pub use tc::TcShaperDataplane;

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
        let (derived_overhead, derived_mpu) = qdisc::derive_overhead_mpu(&link.kind, &link.vlan);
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
    /// Run dataplane startup readiness checks (state directory writability,
    /// permissions, legacy receipt migration, and `tc` JSON capability).
    pub async fn preflight(&self) -> Result<(), String> {
        self.dataplane.preflight().await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IfaceProbe {
    Present(u32),
    Missing,
    Error,
}

impl IfaceProbe {
    fn can_retire(before: Self, after: Self) -> bool {
        match after {
            // Confirmed absent from the kernel (`ENODEV` / no matching link): its qdisc tree is gone.
            Self::Missing => true,
            // Same interface index before and after a clean inner reconcile/teardown: safely removed.
            Self::Present(after_idx) => {
                matches!(before, Self::Present(before_idx) if before_idx == after_idx)
            }
            // Transient lookup failure: keep the chain routed via TC until verified.
            Self::Error => false,
        }
    }
}

trait ShapedChainSwitch: Send + Sync {
    fn set_chain(&self, chain: u16, enabled: bool) -> Result<(), String>;
}

impl ShapedChainSwitch for ShapedChains {
    fn set_chain(&self, chain: u16, enabled: bool) -> Result<(), String> {
        self.set(chain, enabled).map_err(|e| e.to_string())
    }
}

#[async_trait::async_trait]
trait IfaceProber: Send + Sync {
    async fn probe(&self, iface: &str) -> IfaceProbe;
}

struct NetlinkIfaceProber;

#[async_trait::async_trait]
impl IfaceProber for NetlinkIfaceProber {
    async fn probe(&self, iface: &str) -> IfaceProbe {
        use futures::stream::TryStreamExt;
        let Ok(handle) = crate::netlink::handle::create_handle() else {
            return IfaceProbe::Error;
        };
        let mut links = handle.link().get().match_name(iface.to_string()).execute();
        match links.try_next().await {
            Ok(Some(msg)) => crate::netlink::convert::parse_link_message(msg)
                .map(|d| IfaceProbe::Present(d.index))
                .unwrap_or(IfaceProbe::Error),
            Ok(None) => IfaceProbe::Missing,
            Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => {
                IfaceProbe::Missing
            }
            Err(_) => IfaceProbe::Error,
        }
    }
}

struct XdpShaperInner<D, S, P> {
    inner: D,
    shaped: Arc<S>,
    prober: P,
    active: Mutex<HashMap<u16, HashSet<String>>>,
}

impl<D, S, P> XdpShaperInner<D, S, P>
where
    D: WanShaperDataplane,
    S: ShapedChainSwitch,
    P: IfaceProber,
{
    fn new(inner: D, shaped: Arc<S>, prober: P) -> Self {
        Self { inner, shaped, prober, active: Mutex::default() }
    }

    async fn apply(&self, plans: &[IfaceShaperPlan], shutdown: bool) -> Vec<(String, String)> {
        let mut active = self.active.lock().await;
        let mut desired = HashSet::new();
        for plan in plans {
            for link in &plan.links {
                let chain = link.chain_id;
                desired.insert((chain, plan.iface.as_str()));
                if !active.contains_key(&chain)
                    && let Err(err) = self.shaped.set_chain(chain, true)
                {
                    return vec![(plan.iface.clone(), err)];
                }
                active.entry(chain).or_default().insert(plan.iface.clone());
            }
        }

        // A missing device can be silently deferred by the executor. Check
        // identity on both sides of a removal, only on the control path.
        let mut retiring = HashMap::new();
        for (chain, ifaces) in active.iter() {
            for iface in ifaces {
                if !desired.contains(&(*chain, iface.as_str())) && !retiring.contains_key(iface) {
                    retiring.insert(iface.clone(), self.prober.probe(iface).await);
                }
            }
        }
        let mut errors = if shutdown {
            self.inner.teardown_all().await
        } else {
            self.inner.reconcile(plans).await
        };
        // Errors can be global or follow a partial apply. Retry retirement
        // on the next successful reconcile without guessing ownership.
        if !errors.is_empty() {
            return errors;
        }
        let mut retire_ok = HashMap::new();
        for (iface, before) in &retiring {
            let after = self.prober.probe(iface).await;
            retire_ok.insert(iface.clone(), IfaceProbe::can_retire(*before, after));
        }
        active.retain(|chain, ifaces| {
            ifaces.retain(|iface| {
                desired.contains(&(*chain, iface.as_str()))
                    || !retire_ok.get(iface).copied().unwrap_or(false)
            });
            if !ifaces.is_empty() {
                return true;
            }
            if let Err(err) = self.shaped.set_chain(*chain, false) {
                errors.push((format!("chain {chain}"), err));
                return true;
            }
            false
        });
        errors
    }
}

/// Serialize XDP switch changes around the executor, including shutdown.
/// Keep all previous interfaces until their removal has been confirmed.
pub struct XdpShaperDataplane(XdpShaperInner<TcShaperDataplane, ShapedChains, NetlinkIfaceProber>);

impl XdpShaperDataplane {
    pub fn new(inner: TcShaperDataplane, shaped: Arc<ShapedChains>) -> Self {
        Self(XdpShaperInner::new(inner, shaped, NetlinkIfaceProber))
    }
}

#[async_trait::async_trait]
impl WanShaperDataplane for XdpShaperDataplane {
    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        self.0.apply(plans, false).await
    }

    async fn teardown_all(&self) -> Vec<(String, String)> {
        self.0.apply(&[], true).await
    }
}

/// Entry point that turns stored config into dataplane state.
#[derive(Clone)]
pub struct WanShaperService {
    shaper_store: WanLinkShaperRepository,
    link_store: WanLinkRepository,
    dataplane: Arc<dyn WanShaperDataplane>,
}

impl WanShaperService {
    pub fn new(db: LandscapeDBServiceProvider, dataplane: Arc<dyn WanShaperDataplane>) -> Self {
        Self {
            shaper_store: db.wan_link_shaper_store(),
            link_store: db.wan_link_store(),
            dataplane,
        }
    }

    /// Read shapers + WAN links, rebuild plans, and reconcile onto the kernel.
    /// Returns `(iface, error)` entries for failures.
    pub async fn reconcile_once(&self) -> Vec<(String, String)> {
        let shapers = match self.shaper_store.list().await {
            Ok(shapers) => shapers,
            Err(err) => {
                tracing::error!(error = %err, "list wan link shapers failed");
                return Vec::new();
            }
        };
        let links = match self.link_store.list().await {
            Ok(links) => links,
            Err(err) => {
                tracing::error!(error = %err, "list wan links failed");
                return Vec::new();
            }
        };
        let plans = build_iface_plans(&shapers, &links);
        self.dataplane.reconcile(&plans).await
    }

    /// Remove all shaper state (shutdown).
    pub async fn shutdown(&self) -> Vec<(String, String)> {
        self.dataplane.teardown_all().await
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

#[cfg(test)]
mod tests {
    use super::*;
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
            kind,
            vlan,
            v4: Default::default(),
            pd: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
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
            .upsert(link(link_id, "eth0", 0, WanLinkKind::Ethernet, WanLinkVlanConfig::None))
            .await
            .unwrap();
        db.wan_link_shaper_store().upsert(shaper(link_id, true, 100_000)).await.unwrap();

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

    #[derive(Default)]
    struct MockSwitch(StdMutex<Vec<(u16, bool)>>);
    impl ShapedChainSwitch for MockSwitch {
        fn set_chain(&self, chain: u16, enabled: bool) -> Result<(), String> {
            self.0.lock().unwrap().push((chain, enabled));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockProber(StdMutex<HashMap<String, std::collections::VecDeque<IfaceProbe>>>);
    impl MockProber {
        fn push(&self, iface: &str, seq: &[IfaceProbe]) {
            self.0.lock().unwrap().insert(iface.to_string(), seq.iter().copied().collect());
        }
    }
    #[async_trait::async_trait]
    impl IfaceProber for MockProber {
        async fn probe(&self, iface: &str) -> IfaceProbe {
            self.0
                .lock()
                .unwrap()
                .get_mut(iface)
                .and_then(|q| if q.len() > 1 { q.pop_front() } else { q.front().copied() })
                .unwrap_or(IfaceProbe::Missing)
        }
    }

    #[derive(Default)]
    struct ScriptedDataplane {
        errors: StdMutex<Vec<(String, String)>>,
    }
    #[async_trait::async_trait]
    impl WanShaperDataplane for ScriptedDataplane {
        async fn reconcile(&self, _plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
            std::mem::take(&mut *self.errors.lock().unwrap())
        }
        async fn teardown_all(&self) -> Vec<(String, String)> {
            std::mem::take(&mut *self.errors.lock().unwrap())
        }
    }

    fn iface_plan(iface: &str, chain_id: u16) -> IfaceShaperPlan {
        IfaceShaperPlan {
            iface: iface.to_string(),
            aggregate_kbps: 100_000,
            links: vec![LinkShaperSpec {
                chain_id,
                egress_kbps: 50_000,
                overhead: 18,
                mpu: 84,
                diffserv: DiffservMode::Diffserv4,
                ack_filter: false,
                wash: false,
            }],
        }
    }

    #[tokio::test]
    async fn xdp_shaper_retires_present_and_missing_enodev_interfaces() {
        let switch = Arc::new(MockSwitch::default());
        let prober = MockProber::default();
        prober.push("eth0", &[IfaceProbe::Present(10), IfaceProbe::Present(10)]);
        prober.push("ppp0", &[IfaceProbe::Present(11), IfaceProbe::Missing]);
        let dp = XdpShaperInner::new(ScriptedDataplane::default(), switch.clone(), prober);

        assert!(dp.apply(&[iface_plan("eth0", 3), iface_plan("ppp0", 4)], false).await.is_empty());
        assert!(dp.apply(&[], false).await.is_empty());

        let events = switch.0.lock().unwrap().clone();
        assert!(events.contains(&(3, true)));
        assert!(events.contains(&(4, true)));
        assert!(events.contains(&(3, false)));
        assert!(events.contains(&(4, false)));
    }

    #[tokio::test]
    async fn xdp_shaper_retains_chain_on_error_recreate_or_inner_failure() {
        let switch = Arc::new(MockSwitch::default());
        let dp = XdpShaperInner::new(
            ScriptedDataplane::default(),
            switch.clone(),
            MockProber::default(),
        );

        assert!(dp.apply(&[iface_plan("eth0", 5)], false).await.is_empty());
        // 1) Inner failure must keep chain 5 active without retiring it.
        dp.prober.push("eth0", &[IfaceProbe::Present(10)]);
        *dp.inner.errors.lock().unwrap() = vec![("eth0".into(), "transient tc failure".into())];
        assert!(!dp.apply(&[], false).await.is_empty());
        // 2) Probe error must keep chain 5 active.
        dp.prober.push("eth0", &[IfaceProbe::Present(10), IfaceProbe::Error]);
        assert!(dp.apply(&[], false).await.is_empty());
        // 3) Recreated ifindex (10 -> 20) must keep chain 5 active.
        dp.prober.push("eth0", &[IfaceProbe::Present(10), IfaceProbe::Present(20)]);
        assert!(dp.apply(&[], false).await.is_empty());
        assert!(!switch.0.lock().unwrap().contains(&(5, false)));
        // 4) Stable Present(20) -> Present(20) retires cleanly on teardown_all.
        dp.prober.push("eth0", &[IfaceProbe::Present(20), IfaceProbe::Present(20)]);
        assert!(dp.apply(&[], true).await.is_empty());
        assert!(switch.0.lock().unwrap().contains(&(5, false)));
    }
}
