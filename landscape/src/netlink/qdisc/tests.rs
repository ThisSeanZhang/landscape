//! Unit and real-kernel regression tests for the WAN shaper qdisc reconciler.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};

use landscape_common::domain::wan::link::{WanLinkKind, WanLinkVlanConfig};
use landscape_common::domain::wan::shaper::DiffservMode;
use serde_json::{Value, json};

use super::backend::{
    IdentityStatus, ParsedCakeQdisc, ParsedRootHtb, TcBackend, TcExecError, VerifyError,
    check_and_capture_rows, implicit_mq, match_and_capture_object, parse_iproute2_version,
    unconfigured, validate_iproute2_version,
};
use super::model::{
    IfaceShaperPlan, LEGACY_DEFAULT_MINOR, LinkShaperSpec, Object, ObservedClassParams, ROOT,
    burst_bytes_matches_ticks, changes, derive_overhead_mpu, expected_default_quantum,
    format_ticks_v612, format_ticks_v616, is_valid_1600_burst_ticks, leaf_handle, objects,
    ticks_iproute2_v612, ticks_iproute2_v616,
};
use super::reconcile::{
    IfaceIdentity, Receipt, ReceiptJournal, ReconcileOutcome, reconcile_iface,
    reconcile_iface_with_backend,
};

fn spec(chain_id: u16, kbps: u32) -> LinkShaperSpec {
    LinkShaperSpec {
        chain_id,
        egress_kbps: kbps,
        overhead: 38,
        mpu: 84,
        diffserv: DiffservMode::Diffserv4,
        ack_filter: true,
        wash: false,
    }
}

fn plan(links: Vec<LinkShaperSpec>) -> IfaceShaperPlan {
    IfaceShaperPlan {
        iface: "wan".into(),
        aggregate_kbps: 100_000,
        links,
    }
}

struct FnJournal<F>(F);

#[async_trait::async_trait]
impl<F> ReceiptJournal for FnJournal<F>
where
    F: FnMut(Option<Receipt>) -> Result<(), String> + Send,
{
    async fn write(&mut self, receipt: Option<Receipt>) -> Result<(), String> {
        (self.0)(receipt)
    }
}

#[derive(Clone, Copy)]
enum BurstFlavor {
    Iproute2V612,
    Iproute2V616,
}

type MockShowHook = Box<dyn Fn(&mut MockTcState) + Send>;

#[derive(Default)]
struct MockTcState {
    tc_version_err: Option<String>,
    identity: Option<IdentityStatus>,
    identity_seq: VecDeque<IdentityStatus>,
    qdiscs: Vec<Value>,
    classes: Vec<Value>,
    htb_ticks: BTreeMap<String, (u32, u32)>,
    class_burst_overrides: BTreeMap<String, (u64, u64)>,
    root_filters: Vec<Value>,
    child_filters: BTreeMap<String, Vec<Value>>,
    burst_flavor: Option<BurstFlavor>,
    direct_qlen: u32,
    run_log: Vec<Vec<String>>,
    /// Optional hook triggered on the Nth `show` call (1-based) to inject
    /// transient failures, partial state, or external drift during final verify.
    show_count: usize,
    fail_show_on_calls: BTreeMap<usize, VerifyError>,
    mutate_on_show_call: BTreeMap<usize, MockShowHook>,
    fail_run_on_call: BTreeMap<usize, TcExecError>,
    fail_run_after_commit_on_call: BTreeMap<usize, TcExecError>,
    pre_run_hook: BTreeMap<usize, MockShowHook>,
    block_before_run_call: Option<(usize, Arc<tokio::sync::Notify>)>,
    block_after_run_call: Option<(usize, Arc<tokio::sync::Notify>)>,
}

struct MockTcBackend {
    state: Arc<StdMutex<MockTcState>>,
}

impl MockTcBackend {
    fn new(flavor: BurstFlavor, direct_qlen: u32) -> Self {
        let st = MockTcState {
            burst_flavor: Some(flavor),
            direct_qlen,
            qdiscs: vec![json!({"kind":"noqueue","handle":"0:","root":true,"options":{}})],
            ..Default::default()
        };
        Self { state: Arc::new(StdMutex::new(st)) }
    }

    fn compute_ticks(flavor: BurstFlavor, bytes_per_sec: u64) -> u32 {
        match flavor {
            BurstFlavor::Iproute2V612 => ticks_iproute2_v612(bytes_per_sec),
            BurstFlavor::Iproute2V616 => ticks_iproute2_v616(bytes_per_sec),
        }
    }

    fn format_burst(flavor: BurstFlavor, bytes_per_sec: u64, ticks: u32) -> u64 {
        match flavor {
            BurstFlavor::Iproute2V612 => format_ticks_v612(bytes_per_sec, ticks),
            BurstFlavor::Iproute2V616 => format_ticks_v616(bytes_per_sec, ticks),
        }
    }

    fn apply_cmd(st: &mut MockTcState, args: &[String]) -> Result<(), TcExecError> {
        let flavor = st.burst_flavor.unwrap_or(BurstFlavor::Iproute2V616);
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        match words.as_slice() {
            ["qdisc", "add", "dev", _, "root", "handle", "1:", "htb", "default", def] => {
                st.qdiscs.retain(|r| r["root"] != true);
                st.qdiscs.push(json!({
                    "kind": "htb", "root": true, "handle": "1:",
                    "options": { "r2q": 10, "default": def, "direct_qlen": st.direct_qlen }
                }));
            }
            ["qdisc", "del", "dev", _, "root", "handle", "1:", "htb"] => {
                st.qdiscs.clear();
                st.classes.clear();
                st.htb_ticks.clear();
                st.class_burst_overrides.clear();
                st.root_filters.clear();
                st.qdiscs.push(json!({"kind":"noqueue","handle":"0:","root":true,"options":{}}));
            }
            [
                "class",
                action @ ("add" | "change"),
                "dev",
                _,
                "parent",
                "1:",
                "classid",
                cid,
                "htb",
                "rate",
                rate_str,
                "ceil",
                _,
                "burst",
                "1600",
                "cburst",
                "1600",
            ] => {
                let kbps: u64 = rate_str.trim_end_matches("kbit").parse().unwrap();
                let bytes = kbps * 125;
                let ticks = Self::compute_ticks(flavor, bytes);
                let burst = Self::format_burst(flavor, bytes, ticks);
                let quantum = expected_default_quantum(bytes);
                if *action == "change" {
                    st.classes.retain(|c| c["handle"] != *cid);
                }
                st.htb_ticks.insert((*cid).to_string(), (ticks, ticks));
                st.class_burst_overrides.remove(*cid);
                st.classes.push(json!({
                    "class": "htb", "root": true, "handle": cid,
                    "rate": bytes, "ceil": bytes, "burst": burst, "cburst": burst,
                    "prio": 0, "quantum": quantum, "linklayer": "ethernet",
                    "level": 0, "mpu_rate": 0, "mpu_ceil": 0,
                    "burst_cell": 1, "cburst_cell": 1
                }));
            }
            ["class", "del", "dev", _, "parent", "1:", "classid", cid] => {
                st.classes.retain(|c| c["handle"] != *cid);
                st.htb_ticks.remove(*cid);
                st.class_burst_overrides.remove(*cid);
            }
            [
                "qdisc",
                action @ ("add" | "change"),
                "dev",
                _,
                "parent",
                parent,
                "handle",
                handle,
                "cake",
                rest @ ..,
            ] => {
                let mut bw = 0u64;
                let mut overhead = 0i64;
                let mut mpu: Option<u64> = None;
                let mut diffserv = "diffserv4";
                let mut ack = "disabled";
                let mut wash = false;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i] {
                        "bandwidth" => {
                            bw = rest[i + 1].trim_end_matches("kbit").parse::<u64>().unwrap() * 125;
                            i += 2;
                        }
                        "overhead" => {
                            overhead = rest[i + 1].parse::<i64>().unwrap();
                            i += 2;
                        }
                        "mpu" => {
                            let v = rest[i + 1].parse::<u64>().unwrap();
                            if v > 0 {
                                mpu = Some(v);
                            }
                            i += 2;
                        }
                        "diffserv4" => {
                            diffserv = "diffserv4";
                            i += 1;
                        }
                        "besteffort" => {
                            diffserv = "besteffort";
                            i += 1;
                        }
                        "ack-filter" => {
                            ack = "enabled";
                            i += 1;
                        }
                        "no-ack-filter" => {
                            ack = "disabled";
                            i += 1;
                        }
                        "wash" => {
                            wash = true;
                            i += 1;
                        }
                        "nowash" => {
                            wash = false;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                // Model real Linux sch_cake + iproute2 q_cake behavior:
                // `change` without non-zero `mpu` preserves prior kernel `rate_mpu`!
                let prev_mpu = if *action == "change" {
                    st.qdiscs
                        .iter()
                        .find(|q| q["handle"] == *handle)
                        .and_then(|q| q["options"].get("mpu"))
                        .and_then(Value::as_u64)
                } else {
                    None
                };
                let effective_mpu = mpu.or(prev_mpu);
                st.qdiscs.retain(|q| q["handle"] != *handle);
                let mut opts = json!({
                    "bandwidth": bw, "diffserv": diffserv, "overhead": overhead,
                    "flowmode": "triple-isolate", "nat": false, "ingress": false,
                    "split_gso": true, "rtt": 100000, "raw": false,
                    "atm": "noatm", "fwmark": "0", "wash": wash, "ack-filter": ack
                });
                if let Some(m) = effective_mpu {
                    opts["mpu"] = m.into();
                }
                st.qdiscs.push(json!({
                    "kind": "cake", "handle": handle, "parent": parent, "options": opts
                }));
            }
            ["qdisc", "del", "dev", _, "parent", _, "handle", handle] => {
                st.qdiscs.retain(|q| q["handle"] != *handle);
            }
            [
                "filter",
                "add",
                "dev",
                _,
                "parent",
                "1:",
                "protocol",
                "all",
                "pref",
                pref,
                "handle",
                _,
                "fw",
                "flowid",
                cid,
            ] => {
                let p: u32 = pref.parse().unwrap();
                st.root_filters.push(json!({
                    "kind": "fw", "chain": 0, "protocol": "all", "pref": p
                }));
                st.root_filters.push(json!({
                    "kind": "fw", "chain": 0, "protocol": "all", "pref": p,
                    "options": {
                        "fw": { "mark": format!("0x{p:x}"), "mask": "0xffffffff" },
                        "classid": cid
                    }
                }));
            }
            [
                "filter",
                "del",
                "dev",
                _,
                "parent",
                "1:",
                "protocol",
                "all",
                "pref",
                pref,
                "handle",
                _,
                "fw",
            ] => {
                let p: u32 = pref.parse().unwrap();
                st.root_filters.retain(|f| f["pref"] != p);
            }
            other => {
                return Err(TcExecError::CommandFailed(format!("unsupported mock tc: {other:?}")));
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl TcBackend for MockTcBackend {
    async fn check_tc_support(&self) -> Result<(), String> {
        let st = self.state.lock().unwrap();
        match &st.tc_version_err {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    async fn verify_identity(&self, _id: &IfaceIdentity) -> IdentityStatus {
        let mut st = self.state.lock().unwrap();
        if let Some(next) = st.identity_seq.pop_front() {
            return next;
        }
        st.identity.clone().unwrap_or(IdentityStatus::Match)
    }

    async fn run_tc(&self, args: &[String]) -> Result<Vec<u8>, TcExecError> {
        let pre_notify = {
            let mut st = self.state.lock().unwrap();
            st.run_log.push(args.to_vec());
            let call = st.run_log.len();
            if let Some((target, notify)) = &st.block_before_run_call
                && *target == call
            {
                Some(notify.clone())
            } else {
                None
            }
        };
        if let Some(notify) = pre_notify {
            notify.notify_one();
            std::future::pending::<()>().await;
        }
        let post_notify = {
            let mut st = self.state.lock().unwrap();
            let call = st.run_log.len();
            if let Some(hook) = st.pre_run_hook.remove(&call) {
                hook(&mut st);
            }
            if let Some(err) = st.fail_run_on_call.remove(&call) {
                return Err(err);
            }
            Self::apply_cmd(&mut st, args)?;
            if let Some(err) = st.fail_run_after_commit_on_call.remove(&call) {
                return Err(err);
            }
            if let Some((target, notify)) = &st.block_after_run_call
                && *target == call
            {
                Some(notify.clone())
            } else {
                None
            }
        };
        if let Some(notify) = post_notify {
            notify.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(Vec::new())
    }

    async fn show(
        &self,
        kind: &str,
        _iface: &str,
        parent: Option<&str>,
    ) -> Result<Vec<Value>, VerifyError> {
        let mut st = self.state.lock().unwrap();
        st.show_count += 1;
        let call = st.show_count;
        if let Some(mutator) = st.mutate_on_show_call.remove(&call) {
            mutator(&mut st);
        }
        if let Some(err) = st.fail_show_on_calls.remove(&call) {
            return Err(err);
        }
        Ok(match (kind, parent) {
            ("qdisc", None) => st.qdiscs.clone(),
            ("class", Some(ROOT)) => {
                let flavor = st.burst_flavor.unwrap_or(BurstFlavor::Iproute2V616);
                st.classes
                    .iter()
                    .map(|row| {
                        let mut out = row.clone();
                        if let Some(handle) = row.get("handle").and_then(Value::as_str) {
                            if let Some(&(b, cb)) = st.class_burst_overrides.get(handle) {
                                out["burst"] = b.into();
                                out["cburst"] = cb.into();
                            } else if let Some(&(bt, cbt)) = st.htb_ticks.get(handle)
                                && let Some(rate) = row.get("rate").and_then(Value::as_u64)
                            {
                                out["burst"] = Self::format_burst(flavor, rate, bt).into();
                                out["cburst"] = Self::format_burst(flavor, rate, cbt).into();
                            }
                        }
                        out
                    })
                    .collect()
            }
            ("filter", Some(ROOT)) => st.root_filters.clone(),
            ("filter", Some(p)) => st.child_filters.get(p).cloned().unwrap_or_default(),
            _ => Vec::new(),
        })
    }

    async fn read_htb_class_ticks(
        &self,
        _id: &IfaceIdentity,
    ) -> Result<BTreeMap<String, (u32, u32)>, VerifyError> {
        Ok(self.state.lock().unwrap().htb_ticks.clone())
    }
}

#[test]
fn overhead_presets() {
    let none = WanLinkVlanConfig::None;
    let single = WanLinkVlanConfig::Single { vid: 1, pcp: 0 };
    let qinq = WanLinkVlanConfig::QinQ {
        outer_tpid: 0x88a8,
        s_vid: 1,
        s_pcp: 0,
        c_vid: 2,
        c_pcp: 0,
    };
    assert_eq!(derive_overhead_mpu(&WanLinkKind::Ethernet, &none), (18, 84));
    assert_eq!(derive_overhead_mpu(&WanLinkKind::Ethernet, &single), (22, 84));
    assert_eq!(derive_overhead_mpu(&WanLinkKind::Ethernet, &qinq), (26, 84));
    assert_eq!(
        derive_overhead_mpu(
            &WanLinkKind::PppoeNative {
                username: String::new(),
                password: String::new(),
                requested_mru: 1492,
                ac_name: None,
                lcp_echo_interval: None,
                redial_backoff_base_secs: None,
            },
            &single
        ),
        (38, 84)
    );
    assert_eq!(
        derive_overhead_mpu(
            &WanLinkKind::Pppd {
                ppp_iface_name: "ppp0".into(),
                peer_id: String::new(),
                password: String::new(),
                ac: None,
                plugin: Default::default(),
            },
            &none
        ),
        (0, 64)
    );
}

#[test]
fn replay_and_change_preserve_root() {
    let old = objects(&plan(vec![spec(10, 4000)]), 0xabcd).unwrap();
    assert!(changes(&old, &old).is_empty());
    let mut link = spec(10, 8000);
    link.ack_filter = false;
    let new = objects(&plan(vec![link]), 0xabcd).unwrap();
    let ops = changes(&old, &new);
    assert_eq!(ops.len(), 1);
    assert_eq!(
        ops[0].1.as_ref().unwrap().command("wan", "change").join(" "),
        "qdisc change dev wan parent 1:a handle 10a: cake bandwidth 8000kbit overhead 38 mpu 84 diffserv4 no-ack-filter nowash"
    );
}

#[test]
fn recover_reordered_receipt_before_teardown() {
    let expected = objects(&plan(vec![spec(10, 4000), spec(11, 6000)]), 0xabcd).unwrap();
    let mut recovered = expected.clone();
    recovered.reverse();
    recovered.sort_by_key(Object::install_order);
    assert_eq!(recovered, expected);
    let removed: Vec<_> =
        changes(&recovered, &[]).into_iter().map(|(obj, _)| obj.unwrap()).collect();
    assert_eq!(removed, expected.into_iter().rev().collect::<Vec<_>>());
}

#[test]
fn prune_one_chain_then_reuse() {
    let ab = objects(&plan(vec![spec(10, 4000), spec(11, 6000)]), 0xabcd).unwrap();
    let b = objects(&plan(vec![spec(11, 6000)]), 0xabcd).unwrap();
    let ops = changes(&ab, &b);
    assert_eq!(ops.len(), 3);
    assert_eq!(
        ops[0].0.as_ref().unwrap().command("wan", "del").join(" "),
        "filter del dev wan parent 1: protocol all pref 10 handle 10 fw"
    );
    assert!(matches!(ops[1].0, Some(Object::Cake(_))));
    assert_eq!(ops[2].0, Some(Object::class(10, 100_000)));
    assert_eq!(changes(&b, &ab).last().unwrap().1, Some(Object::Filter(10)));
}

#[test]
fn refuse_foreign_or_incomplete_readback() {
    let empty_ticks = BTreeMap::new();
    let row =
        json!({"kind":"htb","root":true,"handle":"1:","options":{"r2q":10,"default":"0xfff"}});
    assert!(
        check_and_capture_rows(&[Object::root(0x1234)], vec![row.clone()], &empty_ticks).is_err()
    );
    assert!(check_and_capture_rows(&[], vec![row.clone()], &empty_ticks).is_err());
    assert!(
        check_and_capture_rows(&[Object::root(0xfff), Object::Filter(1)], vec![row], &empty_ticks)
            .is_err()
    );
    assert!(!unconfigured(&[], false));
    assert!(unconfigured(&[], true));
    assert!(!unconfigured(&[json!({"root":true,"handle":"0:"})], true));
}

#[test]
fn verify_fw_target_and_mask() {
    let mut row = json!({
        "kind":"fw","chain":0,"protocol":"all","pref":10,
        "options":{"fw":{"mark":"0xa","mask":"0xffffffff"},"classid":"1:a"}
    });
    assert!(match_and_capture_object(&Object::Filter(10), &row, None).is_some());
    row["options"]["classid"] = "1:b".into();
    assert!(match_and_capture_object(&Object::Filter(10), &row, None).is_none());
    row["options"]["classid"] = "1:a".into();
    row["options"]["fw"]["mask"] = "0xff".into();
    assert!(match_and_capture_object(&Object::Filter(10), &row, None).is_none());
}

#[test]
fn reject_invalid_plan_before_any_writes() {
    assert!(objects(&plan(vec![]), 0xabcd).is_err());
    let mut zero_agg = plan(vec![spec(1, 4000)]);
    zero_agg.aggregate_kbps = 0;
    assert!(objects(&zero_agg, 0xabcd).is_err());
    for id in [0, 1024] {
        assert!(objects(&plan(vec![spec(id, 4000)]), 0xabcd).is_err());
    }
    let mut bad = spec(1, 4000);
    assert!(objects(&plan(vec![bad.clone(), bad.clone()]), 0xabcd).is_err());
    bad.mpu = 257;
    assert!(objects(&plan(vec![bad.clone()]), 0xabcd).is_err());
    bad.mpu = 84;
    bad.overhead = 257;
    assert!(objects(&plan(vec![bad.clone()]), 0xabcd).is_err());
    bad.overhead = -65;
    assert!(objects(&plan(vec![bad]), 0xabcd).is_err());
}

#[test]
fn mq_accepts_implicit_defaults_across_qdiscs_and_queue_counts() {
    let classes = [
        json!({"class":"mq","root":true,"handle":":1"}),
        json!({"class":"mq","root":true,"handle":":2"}),
        json!({"class":"mq","root":true,"handle":":3"}),
        json!({"class":"mq","root":true,"handle":":4"}),
    ];
    let fq_codel_1508 = vec![
        json!({"kind":"mq","root":true,"handle":"0:","options":{}}),
        json!({"kind":"fq_codel","parent":":2","handle":"0:","options":{"quantum":1522}}),
        json!({"kind":"fq_codel","parent":":1","handle":"0:","options":{"quantum":1522}}),
    ];
    assert!(implicit_mq(&fq_codel_1508, &classes));

    // DOWN mq device with 0 active leaves is also valid implicit kernel default.
    assert!(implicit_mq(&fq_codel_1508[..1], &classes));
    // Omitted options on mq root is tolerated.
    assert!(implicit_mq(&[json!({"kind":"mq","root":true,"handle":"0:"})], &classes));

    let fq_rows = vec![
        json!({"kind":"mq","root":true,"handle":"0:","options":{}}),
        json!({"kind":"fq","parent":":1","handle":"0:","options":{}}),
        json!({"kind":"fq","parent":":2","handle":"0:","options":{}}),
        json!({"kind":"fq","parent":":3","handle":"0:","options":{}}),
        json!({"kind":"fq","parent":":4","handle":"0:","options":{}}),
    ];
    assert!(implicit_mq(&fq_rows, &classes));

    let pfifo_rows = vec![
        json!({"kind":"mq","root":true,"handle":"0:","options":{}}),
        json!({"kind":"pfifo_fast","parent":":1","handle":"0:","options":{"bands":3}}),
    ];
    assert!(implicit_mq(&pfifo_rows, &classes));

    assert!(!implicit_mq(&fq_rows[..2], &classes[..0]));
    for (key, value) in [("kind", "cake"), ("handle", "2:"), ("parent", ":1")] {
        let mut other = fq_codel_1508.clone();
        other[1][key] = value.into();
        assert!(!implicit_mq(&other, &classes));
    }
    let mut custom_root = fq_codel_1508.clone();
    custom_root[0]["handle"] = "1:".into();
    assert!(!implicit_mq(&custom_root, &classes));
}

#[test]
fn htb_readback_excludes_statistics_but_checks_options_and_captured_ticks() {
    let obj = Object::class(10, 4000);
    let expected_ticks = ticks_iproute2_v616(500_000);
    let mut ticks = BTreeMap::new();
    ticks.insert("1:a".to_string(), (expected_ticks, expected_ticks));
    let row = json!({
        "class":"htb","root":true,"handle":"1:a","rate":500000,
        "ceil":500000,"burst":1600,"cburst":1600,"prio":0,"quantum":50000,
        "linklayer":"ethernet","level":0,"mpu_rate":0,"mpu_ceil":0,
        "burst_cell":1,"cburst_cell":1,"stats":{"packets":1}
    });
    let captured =
        match_and_capture_object(&obj, &row, Some(&ticks)).expect("initial capture must succeed");
    assert_eq!(
        captured,
        Object::Class {
            id: 10,
            rate_kbps: 4000,
            observed: Some(ObservedClassParams {
                buffer_ticks: expected_ticks,
                cbuffer_ticks: expected_ticks,
                quantum: Some(50000),
            }),
        }
    );
    // Tampering with any option must fail both before and after capture.
    for key in ["prio", "burst", "cburst", "quantum"] {
        let mut other = row.clone();
        other[key] = 3.into();
        assert!(match_and_capture_object(&obj, &other, Some(&ticks)).is_none());
        assert!(match_and_capture_object(&captured, &other, Some(&ticks)).is_none());
    }
    // Missing native netlink ticks must fail closed.
    assert!(match_and_capture_object(&obj, &row, None).is_none());
    assert!(match_and_capture_object(&captured, &row, None).is_none());
}

#[tokio::test]
async fn p0_315_01_htb_burst_discrete_ticks_and_cross_version_upgrade_immunity() {
    // Explicit discrete tick & display byte checks across 100M .. 10G.
    assert_eq!(format_ticks_v612(12_500_000, ticks_iproute2_v612(12_500_000)), 1600); // 100M
    assert_eq!(format_ticks_v612(124_999_875, ticks_iproute2_v612(124_999_875)), 1374); // 999999k
    assert_eq!(format_ticks_v612(125_000_000, ticks_iproute2_v612(125_000_000)), 1375); // 1G
    assert_eq!(format_ticks_v612(312_500_000, ticks_iproute2_v612(312_500_000)), 1250); // 2.5G
    assert_eq!(format_ticks_v612(625_000_000, ticks_iproute2_v612(625_000_000)), 625); // 5G
    assert_eq!(format_ticks_v612(1_250_000_000, ticks_iproute2_v612(1_250_000_000)), 0); // 10G

    assert_eq!(format_ticks_v616(12_500_000, ticks_iproute2_v616(12_500_000)), 1600); // 100M
    assert_eq!(format_ticks_v616(124_999_875, ticks_iproute2_v616(124_999_875)), 1607); // 999999k
    assert_eq!(format_ticks_v616(125_000_000, ticks_iproute2_v616(125_000_000)), 1600); // 1G
    assert_eq!(format_ticks_v616(312_500_000, ticks_iproute2_v616(312_500_000)), 1600); // 2.5G
    assert_eq!(format_ticks_v616(625_000_000, ticks_iproute2_v616(625_000_000)), 1600); // 5G
    assert_eq!(format_ticks_v616(1_250_000_000, ticks_iproute2_v616(1_250_000_000)), 1600); // 10G

    // Independent fixed fixtures matching upstream `iproute2 v6.16` `tc/tc_core.c`
    // (`((double)rate * ((double)ticks / 15.625)) / 1_000_000.0`) — expected
    // values are hardcoded directly rather than computed by the function under test.
    for (
        kbps,
        expected_v612_ticks,
        expected_v616_ticks,
        v612_ticks_as_v612_b,
        v612_ticks_as_v616_b,
        v616_ticks_as_v616_b,
    ) in [
        (175_000u64, 1140u32, 1143u32, 1575u64, 1595u64, 1600u64),
        (834_375u64, 234u32, 240u32, 1460u64, 1561u64, 1602u64),
        (2_375_000u64, 78u32, 85u32, 1187u64, 1482u64, 1615u64),
        (1_000_000u64, 187u32, 200u32, 1375u64, 1496u64, 1600u64),
    ] {
        let bps = kbps * 125;
        assert_eq!(ticks_iproute2_v612(bps), expected_v612_ticks, "v6.12 ticks at {kbps}k");
        assert_eq!(ticks_iproute2_v616(bps), expected_v616_ticks, "v6.16 ticks at {kbps}k");
        assert_eq!(
            format_ticks_v612(bps, expected_v612_ticks),
            v612_ticks_as_v612_b,
            "v6.12 display at {kbps}k"
        );
        assert_eq!(
            format_ticks_v616(bps, expected_v612_ticks),
            v612_ticks_as_v616_b,
            "v6.12->v6.16 upgrade display at {kbps}k"
        );
        assert_eq!(
            format_ticks_v616(bps, expected_v616_ticks),
            v616_ticks_as_v616_b,
            "v6.16 display at {kbps}k"
        );
        assert!(burst_bytes_matches_ticks(bps, expected_v612_ticks, v612_ticks_as_v616_b));
        assert!(burst_bytes_matches_ticks(bps, expected_v616_ticks, v616_ticks_as_v616_b));
    }
    // Verify the off-by-one values produced by the wrong `(ticks / 15_625_000.0)`
    // association order are rejected!
    assert!(!burst_bytes_matches_ticks(175_000 * 125, 1140, 1596));
    assert!(!burst_bytes_matches_ticks(834_375 * 125, 240, 1601));
    assert!(!burst_bytes_matches_ticks(2_375_000 * 125, 85, 1614));

    // Exhaustive `1..=10_000_000 kbit/s` floating-point consistency self-check
    // against upstream `tc/tc_core.c` evaluation order (0 mismatches).
    for kbps in 1u64..=10_000_000 {
        let bps = kbps * 125;
        let t16 = ticks_iproute2_v616(bps);
        let ref_v616 = ((bps as f64) * ((t16 as f64) / 15.625) / 1_000_000.0) as u64;
        assert_eq!(format_ticks_v616(bps, t16), ref_v616, "v6.16 mismatch at {kbps}k");
        let t12 = ticks_iproute2_v612(bps);
        let ref_up = ((bps as f64) * ((t12 as f64) / 15.625) / 1_000_000.0) as u64;
        assert_eq!(format_ticks_v616(bps, t12), ref_up, "v6.12->v6.16 mismatch at {kbps}k");
    }

    // Same kernel tree installed by v6.12 (187 ticks @ 1G, 15 ticks @ 10G) read by v6.16:
    assert_eq!(ticks_iproute2_v612(125_000_000), 187);
    assert_eq!(format_ticks_v616(125_000_000, 187), 1496);
    assert_eq!(ticks_iproute2_v612(1_250_000_000), 15);
    assert_eq!(format_ticks_v616(1_250_000_000, 15), 1200);

    // Arbitrary intermediate values (no continuous 0..=1601 range!) MUST be rejected!
    assert!(!is_valid_1600_burst_ticks(1_250_000_000, 12)); // ~960 B / 1000 B at 10G
    assert!(!is_valid_1600_burst_ticks(1_250_000_000, 17));
    assert!(!is_valid_1600_burst_ticks(125_000_000, 125)); // 1000 B at 1G
    assert!(!burst_bytes_matches_ticks(1_250_000_000, 15, 1000));
    assert!(!burst_bytes_matches_ticks(1_250_000_000, 20, 1000));
    {
        // Even on initial capture, an arbitrary 10G 1000B class is rejected.
        let obj_10g = Object::class(10, 10_000_000);
        let row_1000b = json!({
            "class":"htb","root":true,"handle":"1:a","rate":1_250_000_000u64,
            "ceil":1_250_000_000u64,"burst":1000,"cburst":1000,"prio":0,"quantum":200000,
            "linklayer":"ethernet","level":0,"mpu_rate":0,"mpu_ceil":0,
            "burst_cell":1,"cburst_cell":1
        });
        let mut bad_ticks = BTreeMap::new();
        bad_ticks.insert("1:a".to_string(), (12, 12));
        assert!(match_and_capture_object(&obj_10g, &row_1000b, Some(&bad_ticks)).is_none());
        let mut v612_ticks = BTreeMap::new();
        v612_ticks.insert("1:a".to_string(), (15, 15));
        assert!(match_and_capture_object(&obj_10g, &row_1000b, Some(&v612_ticks)).is_none());
    }

    let rates_kbps = [10_000, 100_000, 999_999, 1_000_000, 2_500_000, 5_000_000, 10_000_000];
    let id = IfaceIdentity { name: "wan0".into(), index: 7 };

    for (install_flavor, upgrade_flavor) in [
        (BurstFlavor::Iproute2V612, BurstFlavor::Iproute2V616),
        (BurstFlavor::Iproute2V616, BurstFlavor::Iproute2V612),
    ] {
        for rate in rates_kbps {
            let backend = MockTcBackend::new(install_flavor, 1000);
            let p = IfaceShaperPlan {
                iface: "wan0".into(),
                aggregate_kbps: rate,
                links: vec![spec(10, rate)],
            };
            let mut j = FnJournal(|_| Ok(()));
            let res = reconcile_iface_with_backend(&backend, &id, None, &mut j, Some(&p))
                .await
                .unwrap_or_else(|e| panic!("rate {rate} kbps failed: {e}"));
            let receipt = match res {
                ReconcileOutcome::Applied { receipt, dirty, chains } => {
                    assert!(dirty);
                    assert_eq!(chains, vec![10]);
                    receipt
                }
                other => panic!("unexpected outcome: {other:?}"),
            };

            // Same-version idempotent replay succeeds with zero writes (`dirty == false`).
            let replay =
                reconcile_iface_with_backend(&backend, &id, Some(&receipt), &mut j, Some(&p))
                    .await
                    .expect("same-version replay must succeed");
            assert!(matches!(replay, ReconcileOutcome::Applied { dirty: false, .. }));

            // Simulate in-place userspace `iproute2` upgrade/downgrade (`v6.12 <-> v6.16`)
            // WITHOUT touching kernel HTB ticks: replay MUST remain green with `dirty == false`!
            backend.state.lock().unwrap().burst_flavor = Some(upgrade_flavor);
            let upgraded =
                reconcile_iface_with_backend(&backend, &id, Some(&receipt), &mut j, Some(&p))
                    .await
                    .unwrap_or_else(|e| {
                        panic!("cross-version iproute2 replay at {rate} kbps failed: {e}")
                    });
            assert!(
                matches!(upgraded, ReconcileOutcome::Applied { dirty: false, .. }),
                "cross-version iproute2 replay must stay clean without false drift"
            );

            // External tampering with kernel HTB ticks after capture MUST be rejected!
            {
                let mut st = backend.state.lock().unwrap();
                let (orig_b, _) = st.htb_ticks["1:a"];
                let tampered_ticks = if orig_b == 200 { 187 } else { orig_b + 1 };
                st.htb_ticks.insert("1:a".to_string(), (tampered_ticks, tampered_ticks));
            }
            let tamper_err =
                reconcile_iface_with_backend(&backend, &id, Some(&receipt), &mut j, Some(&p)).await;
            assert!(
                tamper_err.is_err(),
                "external burst tick tampering at {rate} kbps must be rejected after capture"
            );
        }
    }
}

#[tokio::test]
async fn p0_315_02_cake_mpu_nonzero_to_zero_and_rollback_rebuild() {
    let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
    let id = IfaceIdentity { name: "wan0".into(), index: 8 };
    let mut journal_entries = Vec::new();

    // 1. Install with mpu=84.
    let p_84 = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };
    let receipt_84 = match reconcile_iface_with_backend(
        &backend,
        &id,
        None,
        &mut FnJournal(|r| {
            journal_entries.push(r);
            Ok(())
        }),
        Some(&p_84),
    )
    .await
    .unwrap()
    {
        ReconcileOutcome::Applied { receipt, .. } => receipt,
        other => panic!("unexpected: {other:?}"),
    };

    // 2. Change mpu 84 -> 0 together with bandwidth + wash.
    let mut s_zero = spec(10, 8000);
    s_zero.mpu = 0;
    s_zero.wash = true;
    let p_zero = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![s_zero],
    };
    let prev_cmds = backend.state.lock().unwrap().run_log.len();
    let receipt_zero = match reconcile_iface_with_backend(
        &backend,
        &id,
        Some(&receipt_84),
        &mut FnJournal(|_| Ok(())),
        Some(&p_zero),
    )
    .await
    .expect("84 -> 0 rebuild must succeed")
    {
        ReconcileOutcome::Applied { receipt, .. } => receipt,
        other => panic!("unexpected: {other:?}"),
    };
    let new_cmds: Vec<String> =
        backend.state.lock().unwrap().run_log[prev_cmds..].iter().map(|c| c.join(" ")).collect();
    assert_eq!(new_cmds.len(), 2, "must emit del then add: {new_cmds:?}");
    assert!(new_cmds[0].starts_with("qdisc del dev wan0 parent 1:a handle 10a:"));
    assert!(new_cmds[1].starts_with("qdisc add dev wan0 parent 1:a handle 10a: cake"));
    assert!(!new_cmds[1].contains(" mpu "), "mpu=0 should omit mpu arg");

    // Verify kernel cake genuinely has mpu == 0 (omitted).
    {
        let st = backend.state.lock().unwrap();
        let cake = st.qdiscs.iter().find(|q| q["kind"] == "cake").unwrap();
        let parsed = ParsedCakeQdisc::parse(cake).unwrap();
        assert_eq!(parsed.mpu, 0);
        assert_eq!(parsed.bandwidth, 8000 * 125);
        assert!(parsed.wash);
    }

    // 3. Test 0 -> 84 followed by a failing second step: rollback MUST also rebuild 84 -> 0!
    let mut s_back84 = spec(10, 8000);
    s_back84.mpu = 84;
    s_back84.wash = true;
    let p_fail = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![s_back84, spec(11, 5000)],
    };
    let next_run = backend.state.lock().unwrap().run_log.len() + 2; // fail on adding class 1:b
    backend
        .state
        .lock()
        .unwrap()
        .fail_run_on_call
        .insert(next_run, TcExecError::CommandFailed("simulated class add fail".into()));

    let err = reconcile_iface_with_backend(
        &backend,
        &id,
        Some(&receipt_zero),
        &mut FnJournal(|_| Ok(())),
        Some(&p_fail),
    )
    .await;
    assert!(err.is_err());
    assert!(
        err.as_ref().unwrap_err().contains("rollback: Ok(())"),
        "rollback of 0 -> 84 must cleanly rebuild back to mpu=0: {err:?}"
    );
    let cake =
        backend.state.lock().unwrap().qdiscs.iter().find(|q| q["kind"] == "cake").unwrap().clone();
    assert_eq!(ParsedCakeQdisc::parse(&cake).unwrap().mpu, 0);
}

#[tokio::test]
async fn p0_315_03_final_verify_failure_classifies_transient_partial_and_foreign() {
    let id = IfaceIdentity { name: "wan0".into(), index: 9 };
    let p = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };

    // Case A1: Genuine incomplete apply on final verify (e.g. Filter(10) missing
    // while every remaining live object belongs strictly to `{old, new}`)
    // -> must pass `verify_rollback_ownership` and roll back cleanly to empty baseline!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        // Call 5 is the start of final verify (`show("qdisc")`): remove `root_filters`
        // so the live tree is a strict subset of this transaction's `{old, new}` objects.
        backend.state.lock().unwrap().mutate_on_show_call.insert(
            5,
            Box::new(|st| {
                st.root_filters.clear();
            }),
        );
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("incomplete apply mismatch must error");
        assert!(err.contains("rollback: Ok(())"), "expected clean rollback, got: {err}");
        assert!(last_journal.flatten().is_none(), "empty baseline rollback must clear receipt");
        assert!(
            backend.state.lock().unwrap().qdiscs.iter().all(|q| q["kind"] == "noqueue"),
            "kernel tree must be rolled back to unconfigured"
        );
    }

    // Case A2: External third-party edit to CAKE parameters (`bandwidth` / `wash` / `diffserv`)
    // producing an unattributable third state (neither `old` nor `new`)
    // -> MUST HALT conservatively without rollback, preserving receipt and live tree!
    for (label, mutate) in [
        (
            "bandwidth",
            Box::new(|q: &mut Value| q["options"]["bandwidth"] = (1000 * 125).into())
                as Box<dyn Fn(&mut Value) + Send>,
        ),
        ("wash", Box::new(|q: &mut Value| q["options"]["wash"] = true.into())),
        ("diffserv", Box::new(|q: &mut Value| q["options"]["diffserv"] = "besteffort".into())),
    ] {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend.state.lock().unwrap().mutate_on_show_call.insert(
            5,
            Box::new(move |st| {
                for q in &mut st.qdiscs {
                    if q["kind"] == "cake" {
                        mutate(q);
                    }
                }
            }),
        );
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("external third-party CAKE edit must error");
        assert!(
            err.contains("external drift (halted without rollback)"),
            "external CAKE {label} edit must halt without rollback, got: {err}"
        );
        assert!(
            last_journal.flatten().is_some(),
            "receipt must be preserved when external CAKE {label} edit halts rollback"
        );
        assert!(
            backend.state.lock().unwrap().qdiscs.iter().any(|q| q["kind"] == "cake"),
            "must NOT destroy third-party modified CAKE ({label})"
        );
    }

    // Case A3: External mutation to ALREADY-CAPTURED HTB ticks (200 -> 187 @ 1G)
    // OR root `direct_qlen` (1000 -> 2000) before final verify MUST NOT be matched
    // by any `without_observed()` candidate -> MUST HALT conservatively without rollback!
    {
        let p_1g = IfaceShaperPlan {
            iface: "wan0".into(),
            aggregate_kbps: 1_000_000,
            links: vec![spec(10, 100_000)],
        };
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        // Step 3 captured 200 ticks for class 1:a; tamper to 187 ticks (which
        // is a valid v6.12 tick, so a loose `without_observed()` candidate
        // would erroneously match it!) right before final verify (show call 5).
        backend.state.lock().unwrap().mutate_on_show_call.insert(
            5,
            Box::new(|st| {
                st.htb_ticks.insert("1:a".to_string(), (187, 187));
            }),
        );
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p_1g),
        )
        .await
        .expect_err("external HTB tick mutation before final verify must error");
        assert!(
            err.contains("external drift (halted without rollback)"),
            "external tick mutation 200->187 must halt without rollback, got: {err}"
        );
        assert!(last_journal.flatten().is_some(), "receipt must be preserved");
        assert_eq!(
            backend.state.lock().unwrap().htb_ticks.get("1:a"),
            Some(&(187, 187)),
            "externally modified class must NOT be rolled back or deleted"
        );
    }
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        // Tamper already-captured root `direct_qlen` (1000 -> 2000) before final verify.
        backend.state.lock().unwrap().mutate_on_show_call.insert(
            5,
            Box::new(|st| {
                for q in &mut st.qdiscs {
                    if q["kind"] == "htb" {
                        q["options"]["direct_qlen"] = 2000.into();
                    }
                }
            }),
        );
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("external direct_qlen mutation before final verify must error");
        assert!(
            err.contains("external drift (halted without rollback)"),
            "external direct_qlen mutation must halt without rollback, got: {err}"
        );
        assert!(last_journal.flatten().is_some(), "receipt must be preserved");
        assert!(
            backend.state.lock().unwrap().qdiscs.iter().any(|q| q["kind"] == "htb"),
            "externally modified HTB root must NOT be rolled back"
        );
    }

    // Case B: External drift on final verify (foreign filter or unknown option)
    // -> must HALT conservatively without rolling back!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend.state.lock().unwrap().mutate_on_show_call.insert(
            5,
            Box::new(|st| {
                st.child_filters.insert("10a:".into(), vec![json!({"kind":"u32","pref":1})]);
            }),
        );
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("external drift must error");
        assert!(err.contains("external drift (halted without rollback)"), "got: {err}");
        assert!(last_journal.flatten().is_some(), "receipt must be preserved on drift halt");
        assert!(
            backend.state.lock().unwrap().qdiscs.iter().any(|q| q["kind"] == "htb"),
            "must NOT destroy tree when external drift was detected"
        );
    }

    // Case C: Transient final verify failure (both attempt 1 and bounded retry fail)
    // -> must preserve receipt without destructive undo!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend
            .state
            .lock()
            .unwrap()
            .fail_show_on_calls
            .insert(5, VerifyError::Transient("tc timeout 1".into()));
        backend
            .state
            .lock()
            .unwrap()
            .fail_show_on_calls
            .insert(6, VerifyError::Transient("tc timeout 2".into()));
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("transient final verify failure must error");
        assert!(err.contains("transient failure (receipt preserved"), "got: {err}");
        let saved = last_journal.flatten().expect("pending receipt must be preserved");
        assert!(saved.pending.is_some());
        // Next reconcile recovers immediately from pending!
        let recovered = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&saved),
            &mut FnJournal(|_| Ok(())),
            Some(&p),
        )
        .await
        .expect("subsequent reconcile must converge from preserved pending receipt");
        assert!(matches!(recovered, ReconcileOutcome::Applied { dirty: true, .. }));
    }
}

#[tokio::test]
async fn p1_315_01_cake_leaf_foreign_filter_refused_before_delete() {
    let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
    let id = IfaceIdentity { name: "wan0".into(), index: 11 };
    let p = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };
    let receipt = match reconcile_iface_with_backend(
        &backend,
        &id,
        None,
        &mut FnJournal(|_| Ok(())),
        Some(&p),
    )
    .await
    .unwrap()
    {
        ReconcileOutcome::Applied { receipt, .. } => receipt,
        other => panic!("unexpected: {other:?}"),
    };

    // External component attaches a filter on CAKE leaf 10a:.
    backend
        .state
        .lock()
        .unwrap()
        .child_filters
        .insert(leaf_handle(10), vec![json!({"kind":"u32","pref":5})]);

    // Teardown MUST refuse to delete the CAKE leaf!
    let err = reconcile_iface_with_backend(
        &backend,
        &id,
        Some(&receipt),
        &mut FnJournal(|_| Ok(())),
        None,
    )
    .await
    .expect_err("foreign filter on cake leaf must block teardown");
    assert!(err.contains("10a:"), "error must name the leaf handle: {err}");
    assert!(
        backend.state.lock().unwrap().qdiscs.iter().any(|q| q["handle"] == "10a:"),
        "CAKE leaf must NOT have been deleted"
    );
}

#[tokio::test]
async fn p0_315_03_capture_failure_after_tc_success_included_in_undo_and_recovery() {
    let id = IfaceIdentity { name: "wan0".into(), index: 10 };
    let p = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };

    // Subcase 1: `tc class add` (step 3: chain 10 class) succeeds, then immediate
    // capture readback (`show` call 4) hits a transient error -> preserves the
    // pre-step/post-step pending receipt and converges cleanly on the next run.
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend
            .state
            .lock()
            .unwrap()
            .fail_show_on_calls
            .insert(4, VerifyError::Transient("capture timeout".into()));
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("transient capture error must fail");
        assert!(err.contains("transient observation error"), "got: {err}");
        let saved = last_journal.flatten().expect("pending receipt must be preserved");
        assert!(saved.pending.is_some());

        let recovered = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&saved),
            &mut FnJournal(|_| Ok(())),
            Some(&p),
        )
        .await
        .expect("next reconcile must recover cleanly from preserved pending receipt");
        assert!(
            matches!(recovered, ReconcileOutcome::Applied { chains, .. } if chains == vec![10])
        );
    }

    // Subcase 2: `tc class add` (step 3) succeeds, then capture returns a
    // rollback-eligible mismatch (e.g., class temporarily missing in capture dump
    // while `verify_rollback_ownership` sees it live) -> the newly added class
    // MUST be included in `undo` and cleanly rolled back to empty baseline!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend.state.lock().unwrap().fail_show_on_calls.insert(
            4,
            VerifyError::Mismatch {
                reason: "simulated capture readback miss".into(),
                foreign_detected: false,
            },
        );
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p),
        )
        .await
        .expect_err("rollback-eligible capture miss must roll back");
        assert!(err.contains("rollback: Ok(())"), "expected full rollback including step 3: {err}");
        assert!(last_journal.flatten().is_none(), "rollback to empty baseline must clear receipt");
        let st = backend.state.lock().unwrap();
        assert!(st.classes.is_empty(), "step 3 class must have been rolled back");
        assert!(st.qdiscs.iter().all(|q| q["kind"] == "noqueue"));
    }
}

#[tokio::test]
async fn r4_315_01_command_error_classification_protects_external_objects_and_handles_timeouts() {
    let id = IfaceIdentity { name: "wan0".into(), index: 41 };
    let p10 = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 100_000)],
    };
    let p10_11 = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 200_000,
        links: vec![spec(10, 100_000), spec(11, 100_000)],
    };

    // Case 1: External program preemptively creates an identical-parameter `1:b`
    // class right before our `tc class add 1:b` runs, causing explicit non-zero
    // rejection (`CommandFailed`). Neither this transaction's rollback NOR any
    // subsequent restart/reconcile/teardown may claim or delete external `1:b`!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        let ReconcileOutcome::Applied { receipt: r10, .. } = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|_| Ok(())),
            Some(&p10),
        )
        .await
        .expect("initial chain 10 install") else {
            panic!("expected Applied");
        };

        // Plan `p10_11` changes aggregate 100M -> 200M:
        // ops: change default class, change class 1:a, add class 1:b, add cake 10b:, add fw 11.
        // Inject preemptive external `1:b` + `CommandFailed` on the 3rd new `run_tc` call
        // (which is `tc class add ... classid 1:b`).
        let base_runs = backend.state.lock().unwrap().run_log.len();
        let add_1b_call = base_runs + 3;
        {
            let mut st = backend.state.lock().unwrap();
            let bps = 200_000u64 * 125;
            let ticks = MockTcBackend::compute_ticks(BurstFlavor::Iproute2V616, bps);
            let burst = MockTcBackend::format_burst(BurstFlavor::Iproute2V616, bps, ticks);
            st.pre_run_hook.insert(
                add_1b_call,
                Box::new(move |s| {
                    s.htb_ticks.insert("1:b".into(), (ticks, ticks));
                    s.classes.push(json!({
                        "kind": "htb",
                        "handle": "1:b",
                        "parent": "1:",
                        "options": {
                            "rate": bps,
                            "ceil": bps,
                            "burst": burst,
                            "cburst": burst,
                            "quantum": 1500u64,
                        }
                    }));
                }),
            );
            st.fail_run_on_call.insert(
                add_1b_call,
                TcExecError::CommandFailed(
                    "tc class add dev wan0 parent 1: classid 1:b failed: File exists".into(),
                ),
            );
        }

        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&r10),
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p10_11),
        )
        .await
        .expect_err("preempted class add must halt without rolling back external 1:b");
        assert!(
            err.contains("rollback halted due to external drift"),
            "expected conservative drift halt, got: {err}"
        );

        {
            let st = backend.state.lock().unwrap();
            assert!(
                st.classes.iter().any(|c| c["handle"] == "1:b"),
                "external 1:b MUST NOT be deleted during failed transaction"
            );
            assert!(
                !st.run_log.iter().any(|cmd| cmd.windows(2).any(|w| w == ["del", "dev"])
                    && cmd.contains(&"1:b".to_string())),
                "must never issue tc class del for external 1:b: {:?}",
                st.run_log
            );
        }

        // Disk journal MUST have cleared `pending` and MUST NOT record `Class(11)`!
        let saved = last_journal.flatten().expect("committed receipt must remain on disk");
        assert!(
            saved.pending.is_none(),
            "explicitly rejected add must clear uncommitted pending intent: {saved:?}"
        );
        assert!(
            !saved.tree.iter().any(|o| matches!(o, Object::Class { id: 11, .. })),
            "disk receipt must not claim external 1:b: {saved:?}"
        );

        // Next restart / reconcile (both re-apply AND teardown) MUST STILL refuse to
        // claim or delete external 1:b!
        let err_reapply = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&saved),
            &mut FnJournal(|_| Ok(())),
            Some(&p10_11),
        )
        .await
        .expect_err("next reconcile must still reject foreign 1:b");
        assert!(
            err_reapply.contains("unexpected") || err_reapply.contains("1:b"),
            "got: {err_reapply}"
        );
        let err_teardown = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&saved),
            &mut FnJournal(|_| Ok(())),
            None,
        )
        .await
        .expect_err("teardown must not delete external 1:b");
        assert!(
            err_teardown.contains("unexpected") || err_teardown.contains("1:b"),
            "got: {err_teardown}"
        );
        assert!(
            backend.state.lock().unwrap().classes.iter().any(|c| c["handle"] == "1:b"),
            "external 1:b MUST survive next reconcile and teardown"
        );
    }

    // Case 2: `tc` subprocess fails to spawn (`SpawnFailed`) on step 3 (`Class(10)`):
    // must NOT register undo for step 3, rolls back earlier steps 1 & 2 cleanly, and
    // clears disk receipt to None; when an external `1:a` exists, halts without deleting it.
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend
            .state
            .lock()
            .unwrap()
            .fail_run_on_call
            .insert(3, TcExecError::SpawnFailed("spawn tc failed: ENOENT".into()));
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p10),
        )
        .await
        .expect_err("spawn failure must fail and roll back prior steps");
        assert!(err.contains("rollback: Ok(())"), "got: {err}");
        assert!(last_journal.flatten().is_none(), "empty baseline rollback must clear receipt");
        let st = backend.state.lock().unwrap();
        assert!(st.classes.is_empty());
        assert!(st.qdiscs.iter().all(|q| q["kind"] == "noqueue"));
        assert!(
            !st.run_log
                .iter()
                .any(|cmd| cmd.contains(&"1:a".to_string()) && cmd.contains(&"del".to_string())),
            "must never issue del for step whose tc binary failed to spawn"
        );
    }

    // Case 3: `tc` command times out AND kernel did NOT commit step 3 (`Class(10)`):
    // must halt conservatively WITHOUT destructive rollback, preserve diagnostic
    // pending receipt, and converge cleanly on the next reconcile!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend
            .state
            .lock()
            .unwrap()
            .fail_run_on_call
            .insert(3, TcExecError::TimedOut("tc class add timed out".into()));
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p10),
        )
        .await
        .expect_err("timeout without commit must halt conservatively");
        assert!(
            err.contains("command outcome unknown") && err.contains("without rollback"),
            "got: {err}"
        );
        {
            let st = backend.state.lock().unwrap();
            assert!(
                !st.run_log.iter().any(|cmd| cmd.get(1).map(String::as_str) == Some("del")),
                "timeout must NEVER execute destructive rollback del: {:?}",
                st.run_log
            );
            assert!(st.qdiscs.iter().any(|q| q["kind"] == "htb"), "step 1 root kept");
            assert!(!st.classes.iter().any(|c| c["handle"] == "1:a"), "step 3 uncommitted");
        }
        let saved = last_journal.flatten().expect("diagnostic pending receipt preserved");
        assert!(saved.pending.is_some());

        let recovered = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&saved),
            &mut FnJournal(|_| Ok(())),
            Some(&p10),
        )
        .await
        .expect("next reconcile after uncommitted timeout must converge cleanly");
        assert!(
            matches!(recovered, ReconcileOutcome::Applied { chains, .. } if chains == vec![10])
        );
    }

    // Case 4: `tc` command times out AFTER kernel already committed step 3 (`Class(10)`):
    // must halt conservatively WITHOUT destructive rollback, preserve diagnostic
    // pending receipt, and recover the committed step on the next reconcile!
    {
        let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
        backend
            .state
            .lock()
            .unwrap()
            .fail_run_after_commit_on_call
            .insert(3, TcExecError::TimedOut("tc class add timed out after commit".into()));
        let mut last_journal: Option<Option<Receipt>> = None;
        let err = reconcile_iface_with_backend(
            &backend,
            &id,
            None,
            &mut FnJournal(|r| {
                last_journal = Some(r);
                Ok(())
            }),
            Some(&p10),
        )
        .await
        .expect_err("timeout after commit must halt conservatively");
        assert!(
            err.contains("command outcome unknown") && err.contains("without rollback"),
            "got: {err}"
        );
        {
            let st = backend.state.lock().unwrap();
            assert!(
                !st.run_log.iter().any(|cmd| cmd.get(1).map(String::as_str) == Some("del")),
                "timeout after commit must NEVER execute destructive rollback del"
            );
            assert!(st.classes.iter().any(|c| c["handle"] == "1:a"), "step 3 committed");
        }
        let saved = last_journal.flatten().expect("diagnostic pending receipt preserved");
        assert!(saved.pending.is_some());

        let recovered = reconcile_iface_with_backend(
            &backend,
            &id,
            Some(&saved),
            &mut FnJournal(|_| Ok(())),
            Some(&p10),
        )
        .await
        .expect("next reconcile after committed timeout must recover and converge");
        assert!(
            matches!(recovered, ReconcileOutcome::Applied { chains, .. } if chains == vec![10])
        );
    }
}

#[tokio::test]
async fn p1_315_02_cake_typed_parser_and_iproute2_version_preflight() {
    assert_eq!(parse_iproute2_version("tc utility, iproute2-7.3.0, libbpf 1.8.0"), Some((7, 3)));
    assert_eq!(parse_iproute2_version("tc utility, iproute2-6.8.0"), Some((6, 8)));
    assert_eq!(parse_iproute2_version("tc utility, iproute2-6.1.0"), Some((6, 1)));
    assert!(validate_iproute2_version("tc utility, iproute2-6.8.0").is_ok());
    assert!(validate_iproute2_version("tc utility, iproute2-6.12.0").is_ok());
    assert!(validate_iproute2_version("tc utility, iproute2-7.3.0, libbpf 1.8.0").is_ok());
    assert!(validate_iproute2_version("tc utility, iproute2-6.7.0").is_err());
    assert!(validate_iproute2_version("tc utility, iproute2-6.2.0").is_err());
    assert!(validate_iproute2_version("tc utility, iproute2-6.1.0").is_err());
    assert!(validate_iproute2_version("tc utility, iproute2-ss200127").is_err());
    assert!(validate_iproute2_version("tc utility, custom-unversioned").is_err());

    // Blank stdout must NEVER be accepted as a valid empty JSON array `[]`.
    assert!(serde_json::from_slice::<Vec<Value>>(b"").is_err());
    assert!(serde_json::from_slice::<Vec<Value>>(b"   \n").is_err());
    assert_eq!(serde_json::from_slice::<Vec<Value>>(b"[]\n").unwrap(), Vec::<Value>::new());

    // Verify iproute2-7.3.0 HTB root JSON carrying read-only `direct_packets_stat`,
    // and real `iproute2` `"offload": null` flag detection!
    let mut root_row = json!({
        "kind": "htb", "handle": "1:", "root": true,
        "options": {
            "r2q": 10, "default": "0xffe", "direct_packets_stat": 0, "direct_qlen": 1000
        }
    });
    assert!(matches!(
        match_and_capture_object(
            &Object::Root { default: 0xffe, direct_qlen: None },
            &root_row,
            None
        ),
        Some(Object::Root { default: 0xffe, direct_qlen: Some(1000) })
    ));
    root_row["options"]["offload"] = Value::Null;
    assert!(ParsedRootHtb::parse(&root_row).unwrap().offload);
    assert!(
        match_and_capture_object(
            &Object::Root { default: 0xffe, direct_qlen: None },
            &root_row,
            None
        )
        .is_none(),
        "HTB offload emitted as JSON null must fail closed"
    );
    root_row["options"]["offload"] = false.into();
    assert!(!ParsedRootHtb::parse(&root_row).unwrap().offload);

    // CAKE typed parser tolerates read-only display fields and fwmark "0x0" / 0,
    // while failing closed on `"autorate": "autorate-ingress"` and unknown knobs.
    let link = spec(10, 4000);
    let mut cake_row = json!({
        "kind": "cake", "handle": "10a:", "parent": "1:a",
        "options": {
            "bandwidth": 500000, "diffserv": "diffserv4", "overhead": 38, "mpu": 84,
            "flowmode": "triple-isolate", "nat": false, "ingress": false,
            "split_gso": true, "rtt": 100000, "raw": false, "atm": "noatm",
            "fwmark": "0x0", "wash": false, "ack-filter": "enabled",
            "memory_limit": 4194304, "capacity_estimate": 500000
        }
    });
    assert!(match_and_capture_object(&Object::Cake(link.clone()), &cake_row, None).is_some());

    cake_row["options"]["autorate"] = "autorate-ingress".into();
    assert!(ParsedCakeQdisc::parse(&cake_row).unwrap().autorate);
    assert!(
        match_and_capture_object(&Object::Cake(link.clone()), &cake_row, None).is_none(),
        "CAKE autorate-ingress string must fail closed"
    );
    cake_row["options"]["autorate"] = true.into();
    assert!(match_and_capture_object(&Object::Cake(link.clone()), &cake_row, None).is_none());
    cake_row["options"].as_object_mut().unwrap().remove("autorate");

    cake_row["options"]["future_unknown_tuning"] = "custom".into();
    assert!(match_and_capture_object(&Object::Cake(link), &cake_row, None).is_none());

    // Unsupported tc version fails BEFORE any tc write!
    let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
    backend.state.lock().unwrap().tc_version_err = Some("unsupported iproute2 6.7".into());
    let id = IfaceIdentity { name: "wan0".into(), index: 12 };
    let p = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };
    let err =
        reconcile_iface_with_backend(&backend, &id, None, &mut FnJournal(|_| Ok(())), Some(&p))
            .await
            .expect_err("unsupported tc must fail preflight");
    assert!(err.contains("6.7"));
    assert!(backend.state.lock().unwrap().run_log.is_empty(), "must fail before any tc write");
}

#[tokio::test]
async fn p1_315_03_04_05_empty_dump_direct_qlen_legacy_0xfff_and_identity_change() {
    let id = IfaceIdentity { name: "wan0".into(), index: 15 };
    let p = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };

    // 1. Empty qdisc dump on a confirmed-present device (e.g. freshly created / DOWN) is valid!
    let backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
    backend.state.lock().unwrap().qdiscs.clear();
    let receipt = match reconcile_iface_with_backend(
        &backend,
        &id,
        None,
        &mut FnJournal(|_| Ok(())),
        Some(&p),
    )
    .await
    .expect("empty qdisc dump on confirmed-present device must succeed")
    {
        ReconcileOutcome::Applied { receipt, .. } => receipt,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(matches!(receipt.tree.first(), Some(Object::Root { direct_qlen: Some(1000), .. })));

    // Changing device tx_queue_len afterwards does NOT affect HTB's recorded direct_qlen.
    backend.state.lock().unwrap().direct_qlen = 2000;
    let replay = reconcile_iface_with_backend(
        &backend,
        &id,
        Some(&receipt),
        &mut FnJournal(|_| Ok(())),
        Some(&p),
    )
    .await
    .expect("captured direct_qlen must stay valid even if device tx_queue_len changes");
    assert!(matches!(replay, ReconcileOutcome::Applied { dirty: false, .. }));

    // 2. Legacy 0xfff root emits clear upgrade diagnostic instead of taking over.
    let legacy_backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
    legacy_backend.state.lock().unwrap().qdiscs = vec![json!({
        "kind":"htb","root":true,"handle":"1:",
        "options":{"r2q":10,"default":format!("0x{LEGACY_DEFAULT_MINOR:x}"),"direct_qlen":1000}
    })];
    let legacy_err = reconcile_iface_with_backend(
        &legacy_backend,
        &id,
        None,
        &mut FnJournal(|_| Ok(())),
        Some(&p),
    )
    .await
    .expect_err("legacy 0xfff root must not be silently taken over");
    assert!(legacy_err.contains("0xfff"), "got: {legacy_err}");

    // 3. Identity change mid-transaction aborts immediately without writing to new device.
    let id_backend = MockTcBackend::new(BurstFlavor::Iproute2V616, 1000);
    {
        let mut st = id_backend.state.lock().unwrap();
        st.identity_seq.push_back(IdentityStatus::Match); // initial check
        st.identity_seq.push_back(IdentityStatus::Match); // step 1 pre-journal check
        st.identity_seq.push_back(IdentityStatus::Match); // step 1 pre-run_tc re-check
        st.identity_seq.push_back(IdentityStatus::Changed("ifindex changed 15 -> 99".into())); // step 2
    }
    let id_err =
        reconcile_iface_with_backend(&id_backend, &id, None, &mut FnJournal(|_| Ok(())), Some(&p))
            .await
            .expect_err("identity change must abort");
    assert!(id_err.contains("identity changed"), "got: {id_err}");
    assert_eq!(id_backend.state.lock().unwrap().run_log.len(), 1, "must stop before step 2");
}

#[tokio::test]
async fn p0_315_03_true_crash_without_rollback_recovers_after_every_step() {
    let id = IfaceIdentity { name: "wan0".into(), index: 21 };
    let p = IfaceShaperPlan {
        iface: "wan0".into(),
        aggregate_kbps: 1_000_000,
        links: vec![spec(10, 100_000)],
    };

    // Abort the reconcile task directly (zero rollback runs!) at BOTH points
    // around every `tc` step:
    // - `after_tc == false`: after `journal.write(pending)` BEFORE `run_tc`
    // - `after_tc == true`:  after `run_tc` mutates kernel BEFORE capture/next step
    // Then restart a brand-new reconcile from the persisted receipt and verify
    // convergence for BOTH `Some(&p)` (continue apply) AND `None` (full teardown).
    for after_tc in [false, true] {
        for crash_step in 1..=5usize {
            for recover_to_plan in [true, false] {
                let backend = Arc::new(MockTcBackend::new(BurstFlavor::Iproute2V612, 1000));
                let reached = Arc::new(tokio::sync::Notify::new());
                {
                    let mut st = backend.state.lock().unwrap();
                    if after_tc {
                        st.block_after_run_call = Some((crash_step, reached.clone()));
                    } else {
                        st.block_before_run_call = Some((crash_step, reached.clone()));
                    }
                }
                let persisted = Arc::new(StdMutex::new(None::<Receipt>));
                let task_backend = backend.clone();
                let task_persisted = persisted.clone();
                let task_id = id.clone();
                let task_p = p.clone();
                let handle = tokio::spawn(async move {
                    let mut j = FnJournal(move |entry| {
                        if let Some(r) = entry {
                            *task_persisted.lock().unwrap() = Some(r);
                        }
                        Ok(())
                    });
                    let _ = reconcile_iface_with_backend(
                        task_backend.as_ref(),
                        &task_id,
                        None,
                        &mut j,
                        Some(&task_p),
                    )
                    .await;
                });

                reached.notified().await;
                // Hard-kill the task without running any rollback code!
                handle.abort();
                let _ = handle.await;

                {
                    let mut st = backend.state.lock().unwrap();
                    st.block_before_run_call = None;
                    st.block_after_run_call = None;
                }
                let saved = persisted.lock().unwrap().clone();
                assert!(
                    saved.is_some(),
                    "journal must have persisted before crash (after_tc={after_tc}, step={crash_step})"
                );

                let target = if recover_to_plan { Some(&p) } else { None };
                let recovered = reconcile_iface_with_backend(
                    backend.as_ref(),
                    &id,
                    saved.as_ref(),
                    &mut FnJournal(|_| Ok(())),
                    target,
                )
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "true crash recovery failed (after_tc={after_tc}, step={crash_step}, recover_to_plan={recover_to_plan}): {e}"
                    )
                });
                if recover_to_plan {
                    assert!(
                        matches!(recovered, ReconcileOutcome::Applied { chains, .. } if chains == vec![10])
                    );
                } else {
                    assert!(matches!(recovered, ReconcileOutcome::Removed { .. }));
                    assert!(
                        backend.state.lock().unwrap().qdiscs.iter().all(|q| q["kind"] == "noqueue"),
                        "teardown after crash must leave kernel unconfigured"
                    );
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN and real kernel tc"]
async fn kernel_reconcile_lifecycle_zero_qlen_foreign_and_mq() {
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

    let mut owner: Option<Receipt> = None;
    let mut updates = Vec::new();
    let mut plan_a = IfaceShaperPlan {
        iface: dev.clone(),
        aggregate_kbps: 100_000,
        links: vec![spec(10, 4000)],
    };
    let r1 = reconcile_iface(
        &id,
        owner.as_ref(),
        &mut FnJournal(|r| {
            updates.push(r);
            Ok(())
        }),
        Some(&plan_a),
    )
    .await
    .expect("install on tx_queue_len=0 dummy");
    match r1 {
        ReconcileOutcome::Applied { receipt, dirty, chains } => {
            assert!(dirty);
            assert_eq!(chains, vec![10]);
            owner = Some(receipt);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(!updates.is_empty());

    // Change device txqueuelen to 2000: captured direct_qlen in receipt must keep replay green & clean!
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "txqueuelen", "2000"])
            .status()
            .unwrap()
            .success()
    );
    updates.clear();
    let replay = reconcile_iface(
        &id,
        owner.as_ref(),
        &mut FnJournal(|r| {
            updates.push(r);
            Ok(())
        }),
        Some(&plan_a),
    )
    .await
    .expect("idempotent replay after txqueuelen change");
    assert!(matches!(replay, ReconcileOutcome::Applied { dirty: false, .. }));
    assert!(updates.is_empty());

    // P0-315-01: Gigabit & non-divisible aggregate rates (999999k, 1G, 2.5G) on real kernel
    // verifying native Netlink `TCA_HTB_PARMS` tick capture & strict discrete replay!
    for agg in [999_999u32, 1_000_000, 2_500_000] {
        plan_a.aggregate_kbps = agg;
        let res = reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a))
            .await
            .unwrap_or_else(|e| panic!("real kernel rate {agg} kbps failed: {e}"));
        let receipt = match res {
            ReconcileOutcome::Applied { receipt, .. } => receipt,
            other => panic!("unexpected: {other:?}"),
        };
        let bytes = u64::from(agg) * 125;
        let class_count = receipt
            .tree
            .iter()
            .filter(|o| match o {
                Object::Class { observed: Some(obs), .. } => {
                    obs.buffer_ticks > 0
                        && obs.buffer_ticks == obs.cbuffer_ticks
                        && is_valid_1600_burst_ticks(bytes, obs.buffer_ticks)
                }
                _ => false,
            })
            .count();
        assert_eq!(class_count, 2, "expected 2 HTB classes with valid kernel ticks at {agg} kbps");
        owner = Some(receipt);
        let rep = reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a))
            .await
            .expect("replay at gigabit rate");
        assert!(matches!(rep, ReconcileOutcome::Applied { dirty: false, .. }));
    }

    // P0-315-02: Real kernel CAKE mpu 84 -> 0 (with bandwidth + wash change), then 0 -> 84 -> 0!
    let mut updated = spec(10, 8000);
    updated.mpu = 0;
    updated.ack_filter = false;
    updated.wash = true;
    plan_a.aggregate_kbps = 100_000;
    plan_a.links = vec![updated.clone(), spec(11, 12000)];
    owner = match reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a))
        .await
        .expect("cake mpu 84 -> 0 with bandwidth/wash update")
    {
        ReconcileOutcome::Applied { receipt, .. } => Some(receipt),
        other => panic!("unexpected: {other:?}"),
    };
    let q_json = std::process::Command::new("tc")
        .args(["-j", "-d", "qdisc", "show", "dev", &dev])
        .output()
        .unwrap();
    let rows: Vec<Value> = serde_json::from_slice(&q_json.stdout).unwrap();
    let cake10 = rows.iter().find(|r| r["handle"] == "10a:").expect("cake 10a: present");
    assert_eq!(
        ParsedCakeQdisc::parse(cake10).unwrap().mpu,
        0,
        "kernel cake mpu MUST genuinely be 0 after 84 -> 0 transition"
    );

    // 0 -> 84 -> 0 roundtrip.
    updated.mpu = 84;
    plan_a.links[0] = updated.clone();
    owner = match reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a))
        .await
        .expect("cake mpu 0 -> 84")
    {
        ReconcileOutcome::Applied { receipt, .. } => Some(receipt),
        other => panic!("unexpected: {other:?}"),
    };
    updated.mpu = 0;
    plan_a.links[0] = updated;
    owner = match reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a))
        .await
        .expect("cake mpu 84 -> 0 second time")
    {
        ReconcileOutcome::Applied { receipt, .. } => Some(receipt),
        other => panic!("unexpected: {other:?}"),
    };

    // P1-315-01: External filter on CAKE leaf 10b: blocks pruning chain 11!
    assert!(
        std::process::Command::new("tc")
            .args([
                "filter", "add", "dev", &dev, "parent", "10b:", "protocol", "all", "pref", "5",
                "u32", "match", "u32", "0", "0", "action", "pass",
            ])
            .status()
            .unwrap()
            .success()
    );
    plan_a.links.truncate(1);
    let leaf_err =
        reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a)).await;
    assert!(leaf_err.is_err(), "external filter on CAKE leaf 10b: must block pruning");
    assert!(leaf_err.unwrap_err().contains("10b:"));
    assert!(
        std::process::Command::new("tc")
            .args(["filter", "del", "dev", &dev, "parent", "10b:", "pref", "5"])
            .status()
            .unwrap()
            .success()
    );

    // Now prune chain 11 and tear down completely (with device DOWN to test empty dump!).
    owner = match reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), Some(&plan_a))
        .await
        .expect("prune one chain")
    {
        ReconcileOutcome::Applied { receipt, .. } => Some(receipt),
        other => panic!("unexpected: {other:?}"),
    };
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "down"])
            .status()
            .unwrap()
            .success()
    );
    let torn = reconcile_iface(&id, owner.as_ref(), &mut FnJournal(|_| Ok(())), None)
        .await
        .expect("teardown while interface is DOWN");
    assert!(matches!(torn, ReconcileOutcome::Removed { .. }));
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "dev", &dev, "up"])
            .status()
            .unwrap()
            .success()
    );

    // Foreign qdisc is refused without overwriting it.
    assert!(
        std::process::Command::new("tc")
            .args(["qdisc", "replace", "dev", &dev, "root", "handle", "7:", "fq"])
            .status()
            .unwrap()
            .success()
    );
    assert!(reconcile_iface(&id, None, &mut FnJournal(|_| Ok(())), Some(&plan_a)).await.is_err());
    let show_out =
        std::process::Command::new("tc").args(["qdisc", "show", "dev", &dev]).output().unwrap();
    assert!(String::from_utf8_lossy(&show_out.stdout).contains("7:"));

    // Rollback after mid-install failure from empty baseline clears journal to None.
    assert!(
        std::process::Command::new("tc")
            .args(["qdisc", "del", "dev", &dev, "root"])
            .status()
            .unwrap()
            .success()
    );
    let mut step = 0usize;
    let mut last_journal: Option<Option<Receipt>> = None;
    let err = reconcile_iface(
        &id,
        None,
        &mut FnJournal(|entry| {
            step += 1;
            if step == 3 {
                return Err("injected journal stop".into());
            }
            last_journal = Some(entry);
            Ok(())
        }),
        Some(&plan_a),
    )
    .await;
    assert!(err.is_err());
    assert!(last_journal.flatten().is_none(), "rollback from empty baseline must clear receipt");

    // Real TcShaperDataplane end-to-end (isolated run_dir, zero-write replay, ConfirmedGone).
    {
        use crate::wan_shaper::{IfaceReconcileOutcome, TcShaperDataplane, WanShaperDataplane};
        let run_dir = tempfile::tempdir().unwrap();
        let dp = TcShaperDataplane::with_run_dir(run_dir.path().to_path_buf());
        dp.preflight().await.expect("preflight");
        let rep1 = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        assert!(rep1.is_ok(), "rep1 errors: {:?}", rep1.errors());
        assert_eq!(
            rep1.outcomes.get(&dev),
            Some(&IfaceReconcileOutcome::Applied { ifindex: idx, chains: vec![10] })
        );

        // Find receipt file and confirm idempotent replay does ZERO writes (same mtime + ino).
        let mut receipt_files = Vec::new();
        for entry in std::fs::read_dir(run_dir.path()).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                for sub in std::fs::read_dir(p).unwrap() {
                    let sp = sub.unwrap().path();
                    if sp.extension().and_then(|s| s.to_str()) == Some("json") {
                        receipt_files.push(sp);
                    }
                }
            }
        }
        assert_eq!(receipt_files.len(), 1);
        use std::os::unix::fs::MetadataExt;
        let meta_before = std::fs::metadata(&receipt_files[0]).unwrap();
        let rep2 = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        assert!(rep2.is_ok());
        let meta_after = std::fs::metadata(&receipt_files[0]).unwrap();
        assert_eq!(meta_before.ino(), meta_after.ino(), "clean replay must not rewrite receipt");
        assert_eq!(
            meta_before.mtime_nsec(),
            meta_after.mtime_nsec(),
            "clean replay must not touch receipt mtime"
        );

        let rep_td = dp.teardown_all_report().await.unwrap();
        assert!(rep_td.is_ok());
        assert_eq!(
            rep_td.outcomes.get(&dev),
            Some(&IfaceReconcileOutcome::Removed { ifindex: idx })
        );

        // P0-316-01 shared contract: retiring an absent no-receipt iface returns ConfirmedGone.
        let rep_retire = dp
            .reconcile_report_with_retirements(&[], &["ppp_absent_99".to_string()])
            .await
            .unwrap();
        assert!(rep_retire.is_ok());
        assert_eq!(
            rep_retire.outcomes.get("ppp_absent_99"),
            Some(&IfaceReconcileOutcome::ConfirmedGone)
        );

        // P1-315-05 real kernel test: same-name replacement while old ifindex is
        // still alive under a renamed device MUST fail closed (refuse to overwrite
        // old receipt), and succeed once the old renamed device is deleted.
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

        let rep_conflict = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        match rep_conflict.outcomes.get(&dev) {
            Some(IfaceReconcileOutcome::Failed { error }) => {
                assert!(
                    error.contains(&renamed_dev),
                    "expected error naming renamed device {renamed_dev}, got: {error}"
                );
            }
            other => panic!("same-name replacement with live old ifindex must fail: {other:?}"),
        }

        // Delete the old renamed device (old ifindex genuinely ENODEV), then
        // reconcile cleanly drops stale receipt and installs on the new device!
        assert!(
            std::process::Command::new("ip")
                .args(["link", "del", "dev", &renamed_dev])
                .status()
                .unwrap()
                .success()
        );
        let rep_after_del = dp.reconcile_report(std::slice::from_ref(&plan_a)).await.unwrap();
        assert!(rep_after_del.is_ok(), "post-delete install failed: {:?}", rep_after_del.errors());
        assert_eq!(
            rep_after_del.outcomes.get(&dev),
            Some(&IfaceReconcileOutcome::Applied { ifindex: new_idx, chains: vec![10] })
        );
        let rep_clean = dp.teardown_all_report().await.unwrap();
        assert!(rep_clean.is_ok());
    }

    // Optional real multi-queue hardware NIC test (e.g., igb eth1 in KVM).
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
        let installed =
            match reconcile_iface(&mq_id, None, &mut FnJournal(|_| Ok(())), Some(&mq_plan))
                .await
                .expect("install on real multi-queue mq NIC")
            {
                ReconcileOutcome::Applied { receipt, .. } => receipt,
                other => panic!("unexpected: {other:?}"),
            };
        let removed = reconcile_iface(&mq_id, Some(&installed), &mut FnJournal(|_| Ok(())), None)
            .await
            .expect("teardown back to implicit mq NIC");
        assert!(matches!(removed, ReconcileOutcome::Removed { .. }));
    }
}
