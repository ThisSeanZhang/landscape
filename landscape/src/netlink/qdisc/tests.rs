use std::sync::Mutex;

use landscape_common::domain::wan::link::{WanLinkKind, WanLinkVlanConfig};
use landscape_common::domain::wan::shaper::DiffservMode;
use netlink_packet_core::{Emitable, Parseable};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::tc::{TcHandle, TcMessage};

use super::backend::{
    IdentityStatus, RealTcBackend, TcAction, TcBackend, TcExecError, VerifyError, implicit_mq,
    unconfigured,
};
use super::model::{
    IfaceShaperPlan, LinkShaperSpec, Object, ROOT_HTB_DEFAULT_MINOR, ROOT_HTB_MAJOR,
    derive_overhead_mpu, objects,
};
use super::nla::{
    CAKE_ACK_FILTER, CAKE_ACK_NONE, CAKE_ATM_NONE, CAKE_FLOW_TRIPLE, ETH_P_ALL, HTB_DEFAULT_R2Q,
    LiveCakeQdisc, LiveClass, LiveFilter, LiveFwFilter, LiveHtbClass, LiveQdisc, LiveRootHtb,
    ROOT_HTB_HANDLE, TC_LINKLAYER_ETHERNET, build_tc_message, cake_leaf_handle, class_handle,
    diffserv_to_u32, parse_class_message, parse_filter_message, parse_psched_tick_in_usec,
    parse_qdisc_message, tc_calc_xmittime,
};
use super::reconcile::{
    IfaceIdentity, ReconcileOutcome, reconcile_iface, reconcile_iface_with_backend,
};

fn spec(chain_id: u16, kbps: u32) -> LinkShaperSpec {
    LinkShaperSpec {
        chain_id,
        egress_kbps: kbps,
        overhead: 34,
        mpu: 84,
        diffserv: DiffservMode::Diffserv4,
        ack_filter: true,
        wash: false,
    }
}

fn plan(links: Vec<LinkShaperSpec>) -> IfaceShaperPlan {
    IfaceShaperPlan {
        iface: "eth0".into(),
        aggregate_kbps: 100_000,
        links,
    }
}

fn live_root_htb(handle: TcHandle, default_minor: u16) -> LiveQdisc {
    LiveQdisc::RootHtb(LiveRootHtb {
        handle,
        r2q: HTB_DEFAULT_R2Q,
        default_minor,
        direct_qlen: Some(1000),
        offload: false,
        has_unknown_options: false,
    })
}

fn live_htb_class(minor: u16, rate_kbps: u32) -> LiveClass {
    let bytes = u64::from(rate_kbps) * 125;
    let ticks = tc_calc_xmittime(bytes, 1600);
    LiveClass::Htb(LiveHtbClass {
        handle: class_handle(minor),
        parent: ROOT_HTB_HANDLE,
        rate: bytes,
        ceil: bytes,
        buffer_ticks: ticks,
        cbuffer_ticks: ticks,
        prio: 0,
        level: 0,
        quantum: Some((bytes / 10).clamp(1000, 200_000)),
        linklayer: TC_LINKLAYER_ETHERNET,
        mpu_rate: 0,
        mpu_ceil: 0,
        cell_log_rate: 0,
        cell_log_ceil: 0,
        overhead_rate: 0,
        overhead_ceil: 0,
        has_unknown_options: false,
    })
}

fn live_cake(link: &LinkShaperSpec) -> LiveQdisc {
    LiveQdisc::Cake(LiveCakeQdisc {
        handle: cake_leaf_handle(link.chain_id),
        parent: class_handle(link.chain_id),
        bandwidth: u64::from(link.egress_kbps) * 125,
        diffserv: diffserv_to_u32(link.diffserv),
        overhead: link.overhead,
        mpu: u32::from(link.mpu),
        flowmode: CAKE_FLOW_TRIPLE,
        nat: false,
        ingress: false,
        split_gso: true,
        rtt: 100_000,
        raw: false,
        atm: CAKE_ATM_NONE,
        fwmark: 0,
        wash: link.wash,
        ack_filter: if link.ack_filter { CAKE_ACK_FILTER } else { CAKE_ACK_NONE },
        autorate: false,
        memlimit: Some(0),
        has_unknown_options: false,
    })
}

fn live_fw(id: u16) -> LiveFilter {
    LiveFilter::Fw(LiveFwFilter {
        pref: id,
        protocol: ETH_P_ALL,
        chain: 0,
        mark: u32::from(id),
        mask: 0xffff_ffff,
        classid: class_handle(id),
        has_indev: false,
        has_actions: false,
    })
}

#[derive(Default)]
struct MockState {
    qdiscs: Vec<LiveQdisc>,
    classes: Vec<LiveClass>,
    filters: Vec<LiveFilter>,
    ops: Vec<String>,
    identity: Option<IdentityStatus>,
}

struct MockTcBackend {
    state: Mutex<MockState>,
}

impl MockTcBackend {
    fn new_unconfigured() -> Self {
        Self {
            state: Mutex::new(MockState {
                qdiscs: vec![LiveQdisc::DefaultLeaf {
                    kind: "noqueue".into(),
                    handle: TcHandle::UNSPEC,
                    parent: TcHandle::ROOT,
                }],
                ..Default::default()
            }),
        }
    }

    fn with_qdiscs(qdiscs: Vec<LiveQdisc>) -> Self {
        Self {
            state: Mutex::new(MockState { qdiscs, ..Default::default() }),
        }
    }

    fn ops(&self) -> Vec<String> {
        self.state.lock().unwrap().ops.clone()
    }

    fn clear_ops(&self) {
        self.state.lock().unwrap().ops.clear();
    }
}

#[async_trait::async_trait]
impl TcBackend for MockTcBackend {
    async fn check_tc_support(&self) -> Result<(), String> {
        Ok(())
    }

    async fn verify_identity(&self, _id: &IfaceIdentity) -> IdentityStatus {
        self.state.lock().unwrap().identity.clone().unwrap_or(IdentityStatus::Match)
    }

    async fn apply_object(
        &self,
        _id: &IfaceIdentity,
        action: TcAction,
        obj: &Object,
    ) -> Result<(), TcExecError> {
        let mut s = self.state.lock().unwrap();
        s.ops.push(format!("{action}:{:?}", obj.key()));
        match (action, obj) {
            (TcAction::Add, Object::Root) => {
                s.qdiscs.clear();
                s.qdiscs.push(live_root_htb(ROOT_HTB_HANDLE, ROOT_HTB_DEFAULT_MINOR));
            }
            (TcAction::Del, Object::Root) => {
                s.qdiscs = vec![LiveQdisc::DefaultLeaf {
                    kind: "noqueue".into(),
                    handle: TcHandle::UNSPEC,
                    parent: TcHandle::ROOT,
                }];
                s.classes.clear();
                s.filters.clear();
            }
            (TcAction::Add | TcAction::Change, Object::Class { id, rate_kbps }) => {
                s.classes
                    .retain(|c| !matches!(c, LiveClass::Htb(h) if h.handle == class_handle(*id)));
                s.classes.push(live_htb_class(*id, *rate_kbps));
            }
            (TcAction::Del, Object::Class { id, .. }) => {
                s.classes
                    .retain(|c| !matches!(c, LiveClass::Htb(h) if h.handle == class_handle(*id)));
            }
            (TcAction::Add | TcAction::Change, Object::Cake(link)) => {
                s.qdiscs.retain(
                    |q| !matches!(q, LiveQdisc::Cake(c) if c.parent == class_handle(link.chain_id)),
                );
                s.qdiscs.push(live_cake(link));
            }
            (TcAction::Del, Object::Cake(link)) => {
                s.qdiscs.retain(
                    |q| !matches!(q, LiveQdisc::Cake(c) if c.parent == class_handle(link.chain_id)),
                );
            }
            (TcAction::Add | TcAction::Change, Object::Filter(id)) => {
                s.filters.retain(|f| !matches!(f, LiveFilter::Fw(fw) if fw.pref == *id));
                s.filters.push(live_fw(*id));
            }
            (TcAction::Del, Object::Filter(id)) => {
                s.filters.retain(|f| !matches!(f, LiveFilter::Fw(fw) if fw.pref == *id));
            }
            _ => {}
        }
        Ok(())
    }

    async fn delete_stale_qdisc(
        &self,
        _id: &IfaceIdentity,
        parent: TcHandle,
        handle: TcHandle,
    ) -> Result<(), TcExecError> {
        let mut s = self.state.lock().unwrap();
        s.ops.push(format!("del-stale-qdisc:{parent}/{handle}"));
        s.qdiscs.retain(|q| match q {
            LiveQdisc::Cake(c) => !(c.parent == parent && c.handle == handle),
            LiveQdisc::Other { parent: p, handle: h, .. }
            | LiveQdisc::DefaultLeaf { parent: p, handle: h, .. } => {
                !(*p == parent && *h == handle)
            }
            _ => true,
        });
        Ok(())
    }

    async fn delete_stale_class(
        &self,
        _id: &IfaceIdentity,
        _parent: TcHandle,
        handle: TcHandle,
    ) -> Result<(), TcExecError> {
        let mut s = self.state.lock().unwrap();
        s.ops.push(format!("del-stale-class:{handle}"));
        s.classes.retain(|c| match c {
            LiveClass::Htb(h) => h.handle != handle,
            LiveClass::Other { handle: h, .. } => *h != handle,
            LiveClass::Mq { .. } => true,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn delete_stale_filter(
        &self,
        _id: &IfaceIdentity,
        _parent: TcHandle,
        pref: u16,
        _protocol: u16,
        chain: u32,
        _kind: &str,
        _handle: TcHandle,
    ) -> Result<(), TcExecError> {
        let mut s = self.state.lock().unwrap();
        s.ops.push(format!("del-stale-filter:{pref}:c{chain}"));
        s.filters.retain(|f| match f {
            LiveFilter::Fw(fw) => !(fw.pref == pref && fw.chain == chain),
            LiveFilter::Other { pref: p, chain: c, .. } => !(*p == pref && *c == chain),
            LiveFilter::FwProtoHeader { .. } => true,
        });
        Ok(())
    }

    async fn list_qdiscs(&self, _id: &IfaceIdentity) -> Result<Vec<LiveQdisc>, VerifyError> {
        Ok(self.state.lock().unwrap().qdiscs.clone())
    }

    async fn list_classes(
        &self,
        _id: &IfaceIdentity,
        _parent: Option<TcHandle>,
    ) -> Result<Vec<LiveClass>, VerifyError> {
        Ok(self.state.lock().unwrap().classes.clone())
    }

    async fn list_filters(
        &self,
        _id: &IfaceIdentity,
        _parent: TcHandle,
    ) -> Result<Vec<LiveFilter>, VerifyError> {
        let mut out = Vec::new();
        for f in &self.state.lock().unwrap().filters {
            if let LiveFilter::Fw(fw) = f {
                out.push(LiveFilter::FwProtoHeader {
                    pref: fw.pref,
                    protocol: fw.protocol,
                    chain: fw.chain,
                });
            }
            out.push(f.clone());
        }
        Ok(out)
    }
}

#[test]
fn overhead_presets() {
    let pppoe_native = WanLinkKind::PppoeNative {
        username: String::new(),
        password: String::new(),
        requested_mru: 1492,
        ac_name: None,
        lcp_echo_interval: None,
        redial_backoff_base_secs: None,
    };
    let pppd = WanLinkKind::Pppd {
        ppp_iface_name: "ppp0".into(),
        peer_id: String::new(),
        password: String::new(),
        ac: None,
        plugin: Default::default(),
    };
    assert_eq!(derive_overhead_mpu(&WanLinkKind::Ethernet, &WanLinkVlanConfig::None), (18, 84));
    assert_eq!(
        derive_overhead_mpu(&WanLinkKind::Ethernet, &WanLinkVlanConfig::Single { vid: 10, pcp: 0 }),
        (22, 84)
    );
    assert_eq!(
        derive_overhead_mpu(
            &WanLinkKind::Ethernet,
            &WanLinkVlanConfig::QinQ {
                outer_tpid: Default::default(),
                s_vid: 10,
                s_pcp: 0,
                c_vid: 20,
                c_pcp: 0,
            }
        ),
        (26, 84)
    );
    assert_eq!(derive_overhead_mpu(&pppoe_native, &WanLinkVlanConfig::None), (34, 84));
    assert_eq!(
        derive_overhead_mpu(&pppoe_native, &WanLinkVlanConfig::Single { vid: 10, pcp: 0 }),
        (38, 84)
    );
    assert_eq!(derive_overhead_mpu(&pppd, &WanLinkVlanConfig::None), (0, 64));
}

#[test]
fn objects_validates_plan_bounds() {
    assert!(objects(&plan(vec![])).is_err());
    assert!(objects(&plan(vec![spec(0, 1000)])).is_err());
    assert!(objects(&plan(vec![spec(1024, 1000)])).is_err());
    assert!(objects(&plan(vec![spec(10, 1000), spec(10, 2000)])).is_err());
    assert!(objects(&plan(vec![spec(10, 0)])).is_err());

    let mut bad_mpu = spec(10, 1000);
    bad_mpu.mpu = 257;
    assert!(objects(&plan(vec![bad_mpu])).is_err());

    let mut bad_oh = spec(10, 1000);
    bad_oh.overhead = -65;
    assert!(objects(&plan(vec![bad_oh])).is_err());

    let mut bad_oh_hi = spec(10, 1000);
    bad_oh_hi.overhead = 257;
    assert!(objects(&plan(vec![bad_oh_hi])).is_err());

    let ok = objects(&plan(vec![spec(10, 10_000)])).unwrap();
    assert_eq!(ok.len(), 5);
    assert_eq!(ok[0], Object::Root);
    assert_eq!(ok[1], Object::Class { id: ROOT_HTB_DEFAULT_MINOR, rate_kbps: 100_000 });
}

#[test]
fn nla_encode_decode_roundtrip_and_psched_parsing() {
    assert_eq!(parse_psched_tick_in_usec("000003e8 00000040 000f4240 3b9aca00\n"), Some(15.625));
    assert_eq!(parse_psched_tick_in_usec("invalid"), None);
    assert_eq!(parse_psched_tick_in_usec("00000000 00000040"), None);

    let roundtrip = |msg: RouteNetlinkMessage| -> TcMessage {
        let tc = match msg {
            RouteNetlinkMessage::NewQueueDiscipline(m)
            | RouteNetlinkMessage::NewTrafficClass(m)
            | RouteNetlinkMessage::NewTrafficFilter(m) => m,
            other => panic!("unexpected msg: {other:?}"),
        };
        let mut buf = vec![0u8; tc.buffer_len()];
        tc.emit(&mut buf);
        TcMessage::parse(&buf).expect("parse emitted TcMessage")
    };

    // Root HTB with magic handle 0x4c53: and default 0x4cff
    let root_tc = roundtrip(build_tc_message(7, true, &Object::Root));
    match parse_qdisc_message(&root_tc) {
        LiveQdisc::RootHtb(root) => {
            assert!(root.is_landscape_owned());
            assert_eq!(root.handle, TcHandle { major: ROOT_HTB_MAJOR, minor: 0 });
            assert_eq!(root.default_minor, ROOT_HTB_DEFAULT_MINOR);
            assert_eq!(root.r2q, HTB_DEFAULT_R2Q);
        }
        other => panic!("unexpected root parse: {other:?}"),
    }

    // HTB Class with 64-bit rate (> 4 GB/s)
    let cls_tc =
        roundtrip(build_tc_message(7, true, &Object::Class { id: 10, rate_kbps: 40_000_000 }));
    match parse_class_message(&cls_tc) {
        LiveClass::Htb(cls) => {
            assert_eq!(cls.handle, class_handle(10));
            assert_eq!(cls.parent, ROOT_HTB_HANDLE);
            assert_eq!(cls.rate, 40_000_000u64 * 125);
            assert_eq!(cls.ceil, 40_000_000u64 * 125);
        }
        other => panic!("unexpected class parse: {other:?}"),
    }

    // CAKE leaf keeps 0x100 + chain_id handle, parent is 0x4c53:chain_id
    let link = spec(10, 50_000);
    let cake_tc = roundtrip(build_tc_message(7, true, &Object::Cake(link.clone())));
    assert_eq!(cake_tc.header.handle, TcHandle { major: 0x10a, minor: 0 });
    assert_eq!(cake_tc.header.parent, TcHandle { major: ROOT_HTB_MAJOR, minor: 10 });

    // fw filter maps mark 10 -> 0x4c53:10
    let flt_tc = roundtrip(build_tc_message(7, true, &Object::Filter(10)));
    match parse_filter_message(&flt_tc) {
        LiveFilter::Fw(fw) => {
            assert_eq!(fw.pref, 10);
            assert_eq!(fw.protocol, ETH_P_ALL);
            assert_eq!(fw.mark, 10);
            assert_eq!(fw.mask, 0xffff_ffff);
            assert_eq!(fw.classid, class_handle(10));
        }
        other => panic!("unexpected filter parse: {other:?}"),
    }
}

#[test]
fn unconfigured_and_implicit_mq_detection() {
    assert!(unconfigured(&[], true));
    assert!(!unconfigured(&[], false));
    assert!(unconfigured(
        &[LiveQdisc::DefaultLeaf {
            kind: "fq_codel".into(),
            handle: TcHandle::UNSPEC,
            parent: TcHandle::ROOT,
        }],
        true,
    ));
    assert!(!unconfigured(
        &[LiveQdisc::DefaultLeaf {
            kind: "fq_codel".into(),
            handle: TcHandle { major: 7, minor: 0 },
            parent: TcHandle::ROOT,
        }],
        true,
    ));

    let mq_rows = vec![
        LiveQdisc::MqRoot { handle: TcHandle::UNSPEC, has_options: false },
        LiveQdisc::DefaultLeaf {
            kind: "fq_codel".into(),
            handle: TcHandle::UNSPEC,
            parent: TcHandle { major: 0, minor: 1 },
        },
        LiveQdisc::DefaultLeaf {
            kind: "fq_codel".into(),
            handle: TcHandle::UNSPEC,
            parent: TcHandle { major: 0, minor: 2 },
        },
    ];
    let mq_classes = vec![
        LiveClass::Mq {
            handle: TcHandle { major: 0, minor: 1 },
            parent: TcHandle::ROOT,
        },
        LiveClass::Mq {
            handle: TcHandle { major: 0, minor: 2 },
            parent: TcHandle::ROOT,
        },
    ];
    assert!(implicit_mq(&mq_rows, &mq_classes));
}

#[tokio::test]
async fn declarative_install_replay_update_prune_and_teardown() {
    let backend = MockTcBackend::new_unconfigured();
    let id = IfaceIdentity { name: "eth0".into(), index: 4 };

    // 1. Fresh install on unconfigured interface.
    let p1 = plan(vec![spec(10, 40_000)]);
    let r1 = reconcile_iface_with_backend(&backend, &id, Some(&p1)).await.unwrap();
    assert_eq!(r1, ReconcileOutcome::Applied { chains: vec![10] });
    assert_eq!(
        backend.ops(),
        vec!["add:Root", "add:Class(19711)", "add:Class(10)", "add:Cake(10)", "add:Filter(10)"]
    );

    // 2. Idempotent replay performs zero mutations.
    backend.clear_ops();
    let r2 = reconcile_iface_with_backend(&backend, &id, Some(&p1)).await.unwrap();
    assert_eq!(r2, ReconcileOutcome::Applied { chains: vec![10] });
    assert!(backend.ops().is_empty(), "replay must perform zero netlink mutations");

    // 3. Incremental update: change CAKE rate + add chain 11.
    backend.clear_ops();
    let p2 = plan(vec![spec(10, 50_000), spec(11, 20_000)]);
    let r3 = reconcile_iface_with_backend(&backend, &id, Some(&p2)).await.unwrap();
    assert_eq!(r3, ReconcileOutcome::Applied { chains: vec![10, 11] });
    assert_eq!(
        backend.ops(),
        vec!["change:Cake(10)", "add:Class(11)", "add:Cake(11)", "add:Filter(11)"]
    );

    // 4. CAKE mpu != 0 -> 0 triggers del + add rebuild.
    backend.clear_ops();
    let mut s10_zero = spec(10, 50_000);
    s10_zero.mpu = 0;
    let p3 = plan(vec![s10_zero, spec(11, 20_000)]);
    reconcile_iface_with_backend(&backend, &id, Some(&p3)).await.unwrap();
    assert_eq!(
        backend.ops(),
        vec![
            format!("del-stale-qdisc:{}/{}", class_handle(10), cake_leaf_handle(10)),
            "add:Cake(10)".to_string(),
        ]
    );

    // 5. Prune chain 11: removes filter, cake, class in reverse dependency order.
    backend.clear_ops();
    let p4 = plan(vec![spec(10, 50_000)]);
    let r5 = reconcile_iface_with_backend(&backend, &id, Some(&p4)).await.unwrap();
    assert_eq!(r5, ReconcileOutcome::Applied { chains: vec![10] });
    assert!(backend.ops().contains(&"del-stale-filter:11:c0".to_string()));
    assert!(backend.ops().contains(&format!(
        "del-stale-qdisc:{}/{}",
        class_handle(11),
        cake_leaf_handle(11)
    )));
    assert!(backend.ops().contains(&format!("del-stale-class:{}", class_handle(11))));

    // 6. Teardown deletes root HTB once and leaves interface clean.
    backend.clear_ops();
    let r6 = reconcile_iface_with_backend(&backend, &id, None).await.unwrap();
    assert_eq!(r6, ReconcileOutcome::Removed);
    assert_eq!(backend.ops(), vec!["del:Root"]);

    // 7. Second teardown on already-unconfigured interface is a no-op.
    backend.clear_ops();
    let r7 = reconcile_iface_with_backend(&backend, &id, None).await.unwrap();
    assert_eq!(r7, ReconcileOutcome::Removed);
    assert!(backend.ops().is_empty());
}

#[tokio::test]
async fn foreign_root_filters_are_pruned_before_installing_desired_filters() {
    let backend = MockTcBackend::new_unconfigured();
    let id = IfaceIdentity { name: "eth0".into(), index: 4 };
    let p = plan(vec![spec(10, 40_000)]);
    reconcile_iface_with_backend(&backend, &id, Some(&p)).await.unwrap();

    // Inject a same-pref non-fw filter (u32 pref 10, chain 0) and a non-zero chain filter,
    // and remove the desired fw filter 10 to force reinstall.
    {
        let mut s = backend.state.lock().unwrap();
        s.filters.clear();
        s.filters.push(LiveFilter::Other {
            kind: "u32".into(),
            pref: 10,
            protocol: ETH_P_ALL,
            chain: 0,
            handle: TcHandle { major: 0x800, minor: 0 },
        });
        s.filters.push(LiveFilter::Other {
            kind: "u32".into(),
            pref: 20,
            protocol: ETH_P_ALL,
            chain: 3,
            handle: TcHandle { major: 0x801, minor: 0 },
        });
    }
    backend.clear_ops();

    reconcile_iface_with_backend(&backend, &id, Some(&p)).await.unwrap();
    let ops = backend.ops();
    let del_idx = ops
        .iter()
        .position(|o| o == "del-stale-filter:10:c0")
        .expect("must delete same-pref foreign filter");
    let del_chain3_idx = ops
        .iter()
        .position(|o| o == "del-stale-filter:20:c3")
        .expect("must delete non-zero chain foreign filter");
    let add_idx =
        ops.iter().position(|o| o == "add:Filter(10)").expect("must reinstall desired filter");
    assert!(
        del_idx < add_idx && del_chain3_idx < add_idx,
        "foreign filters must be deleted before adding desired filter: {ops:?}"
    );
}

#[tokio::test]
async fn refuses_foreign_root_qdiscs() {
    let id = IfaceIdentity { name: "eth0".into(), index: 4 };
    let p = plan(vec![spec(10, 40_000)]);

    // Foreign 1: HTB -> refused with zero mutations.
    let foreign_htb =
        MockTcBackend::with_qdiscs(vec![live_root_htb(TcHandle { major: 1, minor: 0 }, 0x1234)]);
    assert!(reconcile_iface_with_backend(&foreign_htb, &id, Some(&p)).await.is_err());
    assert!(foreign_htb.ops().is_empty());

    // Foreign root tbf -> refused on apply; teardown is a no-op (4c53: already absent).
    let foreign_tbf = MockTcBackend::with_qdiscs(vec![LiveQdisc::Other {
        kind: "tbf".into(),
        handle: TcHandle { major: 7, minor: 0 },
        parent: TcHandle::ROOT,
    }]);
    assert!(reconcile_iface_with_backend(&foreign_tbf, &id, Some(&p)).await.is_err());
    assert_eq!(
        reconcile_iface_with_backend(&foreign_tbf, &id, None).await.unwrap(),
        ReconcileOutcome::Removed
    );
    assert!(foreign_tbf.ops().is_empty());

    // Degraded/altered 4c53: root (e.g. wrong default minor or offload) ->
    // MUST fail closed on BOTH apply AND teardown with zero kernel mutations!
    let degraded_default = MockTcBackend::with_qdiscs(vec![live_root_htb(ROOT_HTB_HANDLE, 0x1234)]);
    assert!(reconcile_iface_with_backend(&degraded_default, &id, Some(&p)).await.is_err());
    let td_err = reconcile_iface_with_backend(&degraded_default, &id, None).await.unwrap_err();
    assert!(td_err.contains("degraded or modified 4c53:"), "unexpected error: {td_err}");
    assert!(degraded_default.ops().is_empty());

    let degraded_offload = MockTcBackend::with_qdiscs(vec![LiveQdisc::RootHtb(LiveRootHtb {
        handle: ROOT_HTB_HANDLE,
        r2q: HTB_DEFAULT_R2Q,
        default_minor: ROOT_HTB_DEFAULT_MINOR,
        direct_qlen: Some(1000),
        offload: true,
        has_unknown_options: false,
    })]);
    assert!(reconcile_iface_with_backend(&degraded_offload, &id, Some(&p)).await.is_err());
    assert!(reconcile_iface_with_backend(&degraded_offload, &id, None).await.is_err());
    assert!(degraded_offload.ops().is_empty());
}

#[tokio::test]
async fn device_gone_on_teardown_returns_confirmed_gone() {
    let backend = MockTcBackend::new_unconfigured();
    backend.state.lock().unwrap().identity = Some(IdentityStatus::Gone);
    let id = IfaceIdentity { name: "ppp0".into(), index: 9 };

    let res = reconcile_iface_with_backend(&backend, &id, None).await.unwrap();
    assert_eq!(res, ReconcileOutcome::ConfirmedGone);

    let err = reconcile_iface_with_backend(&backend, &id, Some(&plan(vec![spec(10, 5000)]))).await;
    assert!(err.is_err());
}

#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN and real kernel tc"]
async fn kernel_reconcile_lifecycle_zero_qlen_foreign_and_mq() {
    let _netns_guard = super::KERNEL_TC_TEST_LOCK.lock().await;
    struct DummyGuard(String);
    impl Drop for DummyGuard {
        fn drop(&mut self) {
            let _ = std::process::Command::new("ip").args(["link", "del", &self.0]).status();
        }
    }

    let dev = format!("ldqdisc{}", std::process::id());
    let status = std::process::Command::new("ip")
        .args(["link", "add", "dev", &dev, "type", "dummy"])
        .status()
        .expect("spawn ip link add");
    assert!(status.success(), "ip link add dummy failed");
    let _guard = DummyGuard(dev.clone());
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "txqueuelen", "0", "up"])
            .status()
            .expect("ip link set")
            .success()
    );
    let idx: u32 = std::fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let id = IfaceIdentity { name: dev.clone(), index: idx };

    let mut plan_a = IfaceShaperPlan {
        iface: dev.clone(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };

    // 1. Fresh install on txqueuelen=0 dummy -> magic 0x4c53: + default 0x4cff.
    let r1 = reconcile_iface(&id, Some(&plan_a)).await.expect("install on tx_queue_len=0 dummy");
    assert_eq!(r1, ReconcileOutcome::Applied { chains: vec![10] });

    let live_qdiscs = RealTcBackend::new().list_qdiscs(&id).await.unwrap();
    assert!(
        live_qdiscs.iter().any(|q| matches!(q, LiveQdisc::RootHtb(r) if r.is_landscape_owned()))
    );

    // 2. Idempotent replay after changing txqueuelen.
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "txqueuelen", "2000"])
            .status()
            .unwrap()
            .success()
    );
    let replay = reconcile_iface(&id, Some(&plan_a))
        .await
        .expect("idempotent replay after txqueuelen change");
    assert_eq!(replay, ReconcileOutcome::Applied { chains: vec![10] });

    // 3. Gigabit & non-divisible aggregate rates (999999k, 1G, 2.5G).
    for agg in [999_999u32, 1_000_000, 2_500_000] {
        plan_a.aggregate_kbps = agg;
        let res = reconcile_iface(&id, Some(&plan_a))
            .await
            .unwrap_or_else(|e| panic!("real kernel rate {agg} kbps failed: {e}"));
        assert_eq!(res, ReconcileOutcome::Applied { chains: vec![10] });
    }

    // 4. Real kernel CAKE mpu 84 -> 0 (with bandwidth + wash change), then 0 -> 84 -> 0.
    let mut updated = spec(10, 8000);
    updated.mpu = 0;
    updated.ack_filter = false;
    updated.wash = true;
    plan_a.aggregate_kbps = 100_000;
    plan_a.links = vec![updated.clone(), spec(11, 12000)];
    reconcile_iface(&id, Some(&plan_a)).await.expect("cake mpu 84 -> 0 with bandwidth/wash update");
    let live_qdiscs = RealTcBackend::new().list_qdiscs(&id).await.unwrap();
    let cake10 = live_qdiscs
        .iter()
        .find_map(|q| match q {
            LiveQdisc::Cake(c) if c.handle == cake_leaf_handle(10) => Some(c),
            _ => None,
        })
        .expect("cake 10a: present");
    assert_eq!(cake10.mpu, 0, "kernel cake mpu MUST genuinely be 0 after 84 -> 0 transition");

    updated.mpu = 84;
    plan_a.links[0] = updated.clone();
    reconcile_iface(&id, Some(&plan_a)).await.expect("cake mpu 0 -> 84");
    updated.mpu = 0;
    plan_a.links[0] = updated;
    reconcile_iface(&id, Some(&plan_a)).await.expect("cake mpu 84 -> 0 second time");

    // 5. Prune chain 11 and tear down completely (with device DOWN).
    plan_a.links.truncate(1);
    reconcile_iface(&id, Some(&plan_a)).await.expect("prune one chain");
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "down"])
            .status()
            .unwrap()
            .success()
    );
    let torn = reconcile_iface(&id, None).await.expect("teardown while interface is DOWN");
    assert_eq!(torn, ReconcileOutcome::Removed);
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "up"])
            .status()
            .unwrap()
            .success()
    );

    // 6. Foreign qdisc is refused without overwriting it.
    assert!(
        std::process::Command::new("tc")
            .args(["qdisc", "replace", "dev", &dev, "root", "handle", "7:", "fq"])
            .status()
            .unwrap()
            .success()
    );
    assert!(reconcile_iface(&id, Some(&plan_a)).await.is_err());
    let show_out =
        std::process::Command::new("tc").args(["qdisc", "show", "dev", &dev]).output().unwrap();
    assert!(String::from_utf8_lossy(&show_out.stdout).contains("7:"));
    assert!(
        std::process::Command::new("tc")
            .args(["qdisc", "del", "dev", &dev, "root"])
            .status()
            .unwrap()
            .success()
    );

    // 7. Real TcShaperDataplane end-to-end: zero disk state, netns discovery,
    // automatic retirement of renamed old iface, and ConfirmedGone.
    {
        use crate::wan_shaper::{IfaceReconcileOutcome, TcShaperDataplane, WanShaperDataplane};
        let dp = TcShaperDataplane::new();
        dp.preflight().await.expect("preflight");

        let rep1 = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        assert!(rep1.is_ok(), "rep1 errors: {:?}", rep1.errors());
        assert_eq!(
            rep1.outcomes.get(&dev),
            Some(&IfaceReconcileOutcome::Applied { ifindex: idx, chains: vec![10] })
        );

        let rep_td = dp.teardown_all_report().await.unwrap();
        assert!(rep_td.is_ok(), "teardown errors: {:?}", rep_td.errors());
        assert_eq!(
            rep_td.outcomes.get(&dev),
            Some(&IfaceReconcileOutcome::Removed { ifindex: idx })
        );

        let rep_retire = dp
            .reconcile_report_with_retirements(&[], &["ppp_absent_99".to_string()])
            .await
            .unwrap();
        assert!(rep_retire.is_ok());
        assert_eq!(
            rep_retire.outcomes.get("ppp_absent_99"),
            Some(&IfaceReconcileOutcome::ConfirmedGone)
        );

        // Rename active shaped iface and recreate same-named iface:
        // netns-wide discovery automatically retires `renamed_dev` AND installs on new `dev`!
        let rep_install = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        assert!(rep_install.is_ok(), "reinstall before rename test: {:?}", rep_install.errors());
        let renamed_dev = format!("{dev}o");
        let _renamed_guard = DummyGuard(renamed_dev.clone());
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
        let new_idx: u32 = std::fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_ne!(new_idx, idx);

        let rep_converge = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        assert!(rep_converge.is_ok(), "post-rename converge errors: {:?}", rep_converge.errors());
        assert_eq!(
            rep_converge.outcomes.get(&renamed_dev),
            Some(&IfaceReconcileOutcome::Removed { ifindex: idx })
        );
        assert_eq!(
            rep_converge.outcomes.get(&dev),
            Some(&IfaceReconcileOutcome::Applied { ifindex: new_idx, chains: vec![10] })
        );

        let rep_clean = dp.teardown_all_report().await.unwrap();
        assert!(rep_clean.is_ok());
    }

    if let Ok(mq_dev) = std::env::var("LANDSCAPE_TEST_MQ_IFACE") {
        let mq_idx: u32 = std::fs::read_to_string(format!("/sys/class/net/{mq_dev}/ifindex"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mq_id = IfaceIdentity { name: mq_dev.clone(), index: mq_idx };
        let mq_plan = IfaceShaperPlan {
            iface: mq_dev.clone(),
            aggregate_kbps: 100_000,
            links: vec![spec(10, 5000)],
        };
        assert_eq!(
            reconcile_iface(&mq_id, Some(&mq_plan))
                .await
                .expect("install on real multi-queue mq NIC"),
            ReconcileOutcome::Applied { chains: vec![10] }
        );
        assert_eq!(
            reconcile_iface(&mq_id, None).await.expect("teardown back to implicit mq NIC"),
            ReconcileOutcome::Removed
        );
    }
}
