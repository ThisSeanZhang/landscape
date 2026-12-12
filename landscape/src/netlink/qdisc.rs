//! WAN egress shaper dataplane, backed by the `tc` binary.
//!
//! Layout per egress iface:
//!
//! ```text
//! root 1: htb (per-installation default class)
//!   ├─ class 1:<chain> htb rate/ceil=<aggregate>          (dispatcher)
//!   │     └─ leaf cake <0x100+chain>: bandwidth=<egress_kbps> (the real shaper)
//!   └─ filter fw handle=<chain>  flowid 1:<chain>          (skb->mark == chain)
//! ```
//!
//! HTB only dispatches by `skb->mark` (= chain id) and provides a default
//! class; the per-link rate limiting/pacing/overhead compensation lives on the
//! leaf `cake`. `Σ egress_kbps` must not exceed the physical line rate, so the
//! aggregate class rate can stay high and let cake be the tight limiter.

use landscape_common::domain::wan::link::{WanLinkKind, WanLinkVlanConfig};
use landscape_common::domain::wan::shaper::DiffservMode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

/// Root HTB qdisc handle.
const ROOT: &str = "1:";
/// Leaf cake handles start here so they never collide with the root `1:`.
const LEAF_HANDLE_BASE: u16 = 0x100;

/// One link's shaper parameters (already resolved from config + WAN link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkShaperSpec {
    /// WAN link chain id; also the `skb->mark` value and classid minor.
    pub chain_id: u16,
    /// Leaf cake bandwidth in kbps.
    pub egress_kbps: u32,
    /// Per-packet overhead in bytes (signed, like CAKE's `s16`).
    pub overhead: i32,
    /// Minimum packet size in bytes.
    pub mpu: u16,
    pub diffserv: DiffservMode,
    pub ack_filter: bool,
    pub wash: bool,
}

/// Everything needed to (re)build one egress iface's shaper tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceShaperPlan {
    pub iface: String,
    /// Dispatcher rate for the HTB classes (>= any single link's rate).
    pub aggregate_kbps: u32,
    pub links: Vec<LinkShaperSpec>,
}

/// Derive CAKE overhead/MPU from the link's encapsulation.
pub fn derive_overhead_mpu(kind: &WanLinkKind, vlan: &WanLinkVlanConfig) -> (i32, u16) {
    let vlan_bytes = match vlan {
        WanLinkVlanConfig::None => 0,
        WanLinkVlanConfig::Single { .. } => 4,
        WanLinkVlanConfig::QinQ { .. } => 8,
    };
    let (base, mpu) = match kind {
        WanLinkKind::Ethernet => (18, 84),
        WanLinkKind::PppoeNative { .. } => (34, 84),
        WanLinkKind::Pppd { .. } => (0, 64),
    };
    (base + vlan_bytes, mpu)
}

fn hx(v: u16) -> String {
    format!("{v:x}")
}

fn classid(chain_id: u16) -> String {
    format!("1:{}", hx(chain_id))
}

fn leaf_handle(chain_id: u16) -> String {
    format!("{}:", hx(LEAF_HANDLE_BASE + chain_id))
}

fn diffserv_arg(mode: DiffservMode) -> &'static str {
    match mode {
        DiffservMode::Diffserv4 => "diffserv4",
        DiffservMode::BestEffort => "besteffort",
    }
}

// The default minor is chosen once per installation, outside the chain range.
// It ties a runtime receipt to this root even if another HTB reuses handle 1:.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Object {
    Root(u16),
    Class(u16, u32),
    Cake(LinkShaperSpec),
    Filter(u16),
}

use Object::*;

impl Object {
    // Receipts can contain a partial tree in any order. Rebuild the order
    // used by objects(): root, default class, then class/leaf/fw per chain.
    fn install_order(&self) -> (u16, u8) {
        match self {
            Root(_) => (0, 0),
            Class(id, _) if *id > 1023 => (0, 1),
            Class(id, _) => (*id, 0),
            Cake(link) => (link.chain_id, 1),
            Filter(id) => (*id, 2),
        }
    }

    fn key(&self) -> (&'static str, u16) {
        match self {
            Root(_) => ("root", 0),
            Class(id, _) => ("class", *id),
            Cake(link) => ("cake", link.chain_id),
            Filter(id) => ("filter", *id),
        }
    }

    fn command(&self, iface: &str, action: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut push = |words: &[&str]| args.extend(words.iter().map(|s| s.to_string()));
        let install = action != "del";
        match self {
            Root(default) => {
                push(&["qdisc", action, "dev", iface, "root", "handle", ROOT, "htb"]);
                if install {
                    push(&["default", &format!("0x{default:x}")]);
                }
            }
            Class(id, rate) => {
                push(&["class", action, "dev", iface, "parent", ROOT, "classid", &classid(*id)]);
                if install {
                    let rate = format!("{rate}kbit");
                    push(&["htb", "rate", &rate, "ceil", &rate, "burst", "1600", "cburst", "1600"]);
                }
            }
            Cake(link) => {
                push(&[
                    "qdisc",
                    action,
                    "dev",
                    iface,
                    "parent",
                    &classid(link.chain_id),
                    "handle",
                    &leaf_handle(link.chain_id),
                ]);
                if install {
                    push(&[
                        "cake",
                        "bandwidth",
                        &format!("{}kbit", link.egress_kbps),
                        "overhead",
                        &link.overhead.to_string(),
                        "mpu",
                        &link.mpu.to_string(),
                        diffserv_arg(link.diffserv),
                        if link.ack_filter { "ack-filter" } else { "no-ack-filter" },
                        if link.wash { "wash" } else { "nowash" },
                    ]);
                }
            }
            Filter(id) => {
                // tc parses pref and fw handle as base-0 integers, classids as hex.
                let chain = id.to_string();
                push(&[
                    "filter", action, "dev", iface, "parent", ROOT, "protocol", "all", "pref",
                    &chain, "handle", &chain, "fw",
                ]);
                if install {
                    push(&["flowid", &classid(*id)]);
                }
            }
        }
        args
    }
}

fn objects(plan: &IfaceShaperPlan, default: u16) -> Result<Vec<Object>, String> {
    let mut tree = vec![Root(default), Class(default, plan.aggregate_kbps)];
    let mut seen = std::collections::HashSet::new();
    for link in &plan.links {
        let id = link.chain_id;
        if !(1..=1023).contains(&id)
            || !seen.insert(id)
            || link.mpu > 256
            || !(-64..=256).contains(&link.overhead)
            || link.egress_kbps == 0
            || plan.aggregate_kbps == 0
        {
            return Err(format!("invalid shaper parameters or duplicate chain {id}"));
        }
        tree.extend([Class(id, plan.aggregate_kbps), Cake(link.clone()), Filter(id)]);
    }
    Ok(tree)
}

async fn run_tc(args: &[String]) -> Result<Vec<u8>, String> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Command::new("tc").args(args).kill_on_drop(true).output(),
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
    Ok(out.stdout)
}

async fn show(kind: &str, iface: &str, parent: Option<&str>) -> Result<Vec<Value>, String> {
    let mut args = vec!["-j", "-d", kind, "show", "dev", iface];
    if let Some(id) = parent {
        args.extend(["parent", id]);
    }
    let bytes = run_tc(&args.into_iter().map(String::from).collect::<Vec<_>>()).await?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid tc {kind} output: {e}"))
}

// tc rounds HTB buffers up to whole 64 ns scheduler ticks, then
// reports whole bytes. Pin the input size so rate changes are reproducible.
fn burst(bytes_per_sec: u64) -> u64 {
    const TICKS: u64 = 15_625_000;
    (1600 * TICKS).div_ceil(bytes_per_sec) * bytes_per_sec / TICKS
}

fn matches_object(obj: &Object, row: &Value) -> bool {
    let opts = &row["options"];
    match obj {
        Root(default) => {
            row["root"] == true
                && row["kind"] == "htb"
                && row["handle"] == ROOT
                && opts["r2q"] == 10
                && opts.get("offload").is_none()
                && opts["default"] == format!("0x{default:x}")
        }
        Class(id, rate) => {
            let bytes = u64::from(*rate) * 125;
            bytes > 0
                && row["class"] == "htb"
                && row["root"] == true
                && row["handle"] == classid(*id)
                && row["rate"] == bytes
                && row["prio"] == 0
                && row["quantum"] == (bytes / 10).clamp(1000, 200000)
                && row["burst"] == burst(bytes)
                && row["cburst"] == row["burst"]
                && row["linklayer"] == "ethernet"
                && row["level"] == 0
                && row["mpu_rate"] == 0
                && row["mpu_ceil"] == 0
                && row["burst_cell"] == 1
                && row["cburst_cell"] == 1
                && row.get("overhead").is_none()
                && row["ceil"] == row["rate"]
        }
        Cake(link) => {
            let mut expected = serde_json::json!({
                "bandwidth": u64::from(link.egress_kbps) * 125,
                "diffserv": diffserv_arg(link.diffserv), "overhead": link.overhead,
                "flowmode": "triple-isolate", "nat": false, "ingress": false,
                "split_gso": true, "rtt": 100000, "raw": false,
                "atm": "noatm", "fwmark": "0", "wash": link.wash,
                "ack-filter": if link.ack_filter { "enabled" } else { "disabled" }
            });
            if link.mpu != 0 || opts.get("mpu").is_some() {
                expected["mpu"] = link.mpu.into();
            }
            row["kind"] == "cake"
                && row["handle"] == leaf_handle(link.chain_id)
                && row["parent"] == classid(link.chain_id)
                && opts == &expected
        }
        Filter(id) => {
            row["kind"] == "fw"
                && row["pref"] == *id
                && row["protocol"] == "all"
                && row["chain"] == 0
                && opts["fw"]["mark"] == format!("0x{id:x}")
                && opts["fw"]["mask"] == "0xffffffff"
                && opts["classid"] == classid(*id)
                && opts.get("indev").is_none()
                && opts.get("actions").is_none()
        }
    }
}

fn check_rows(tree: &[Object], mut rows: Vec<Value>) -> Result<(), String> {
    for obj in tree {
        let Some(i) = rows.iter().position(|r| matches_object(obj, r)) else {
            return Err(format!("missing or changed tc object {:?}", obj.key()));
        };
        rows.swap_remove(i);
    }
    if !rows.is_empty() {
        return Err("unexpected tc objects, refusing to modify tree".into());
    }
    Ok(())
}

fn managed_qdiscs(mut rows: Vec<Value>) -> Vec<Value> {
    rows.retain(|r| !matches!(r["kind"].as_str(), Some("clsact" | "ingress")));
    rows
}

fn unconfigured(rows: &[Value]) -> bool {
    matches!(rows, [r] if r["root"] == true && r["handle"] == "0:"
        && matches!(r["kind"].as_str(), Some("noqueue" | "pfifo_fast" | "fq_codel" | "fq")))
}

// Only the kernel-created mq layout with a complete, implicit set of
// default fq_codel leaves. Other defaults and unknown children fail closed.
fn implicit_mq(rows: &[Value], classes: &[Value]) -> bool {
    !classes.is_empty()
        && rows.len() == classes.len() + 1
        && rows.iter().any(|r| {
            r["root"] == true
                && r["kind"] == "mq"
                && r["handle"] == "0:"
                && r["options"] == serde_json::json!({})
        })
        && (1..=classes.len()).all(|i| {
            let id = format!(":{i:x}");
            classes.iter().any(|c| c["class"] == "mq" && c["root"] == true && c["handle"] == id)
                && rows.iter().any(|r| {
                    r["parent"] == id
                        && r["kind"] == "fq_codel"
                        && r["handle"] == "0:"
                        && r["options"]
                            == serde_json::json!({
                                "limit":10240,"flows":1024,"quantum":1514,"target":4999,
                                "interval":99999,"memory_limit":33554432,"ecn":true,"drop_batch":64
                            })
                })
        })
}

async fn available(iface: &str, rows: &[Value]) -> Result<bool, String> {
    if rows.iter().any(|r| r["kind"] == "mq") {
        return Ok(implicit_mq(rows, &show("class", iface, None).await?));
    }
    Ok(unconfigured(rows))
}

async fn verify(iface: &str, tree: &[Object]) -> Result<(), String> {
    verify_before(iface, tree, None).await
}

async fn verify_before(
    iface: &str,
    tree: &[Object],
    deleting: Option<&Object>,
) -> Result<(), String> {
    let mut rows = managed_qdiscs(show("qdisc", iface, None).await?);
    if tree.is_empty() && available(iface, &rows).await? {
        return Ok(());
    }
    if !tree.iter().any(|obj| matches!(obj, Root(_)) && rows.iter().any(|r| matches_object(obj, r)))
    {
        return Err("unrecognized root qdisc".into());
    }
    let qlen = std::fs::read_to_string(format!("/sys/class/net/{iface}/tx_queue_len"))
        .map_err(|e| e.to_string())?;
    let qlen = qlen.trim().parse::<u32>().map_err(|e| e.to_string())?;
    if !rows.iter().any(|r| r["root"] == true && r["options"]["direct_qlen"] == qlen) {
        return Err("unexpected HTB direct queue length".into());
    }
    // Unscoped dumps also include transient CAKE flows after the first packet.
    rows.extend(show("class", iface, Some(ROOT)).await?);
    // iproute2 emits a header (no options) and a detail row for each fw filter.
    for row in show("filter", iface, Some(ROOT)).await? {
        if row.get("options").is_none()
            && row["kind"] == "fw"
            && row["protocol"] == "all"
            && row["chain"] == 0
            && tree.iter().any(|o| matches!(o, Filter(id) if row["pref"] == *id))
        {
            continue;
        }
        rows.push(row);
    }
    check_rows(tree, rows)?;
    for obj in tree {
        // A full scan brackets the transaction. During pruning only the
        // class about to be removed can take child filters with it.
        if let Class(id, _) = obj
            && deleting.is_none_or(|target| target == obj)
            && !show("filter", iface, Some(&classid(*id))).await?.is_empty()
        {
            return Err(format!("unexpected filters on {}", classid(*id)));
        }
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Receipt {
    index: u32,
    tree: Vec<Object>,
    // The only other possible state if the process died around a tc call.
    pending: Option<Vec<Object>>,
}

// Add before pruning. Undo only acknowledged operations, in reverse dependency
// order. Never try to repair a tree that no longer matches our observations.
fn changes(old: &[Object], new: &[Object]) -> Vec<(Option<Object>, Option<Object>)> {
    let mut ops = Vec::new();
    for obj in new {
        let before = old.iter().find(|o| o.key() == obj.key());
        if before != Some(obj) {
            ops.push((before.cloned(), Some(obj.clone())));
        }
    }
    for obj in old.iter().rev() {
        if !new.iter().any(|o| o.key() == obj.key()) {
            ops.push((Some(obj.clone()), None));
        }
    }
    ops
}

async fn update(
    iface: &str,
    index: u32,
    journal: &mut impl FnMut(Receipt) -> Result<(), String>,
    current: &mut Vec<Object>,
    from: Option<Object>,
    to: Option<Object>,
) -> Result<(), String> {
    let args = match (&from, &to) {
        (Some(_), Some(obj)) => obj.command(iface, "change"),
        (None, Some(obj)) => obj.command(iface, "add"),
        (Some(obj), None) => {
            verify_before(iface, current, Some(obj)).await?;
            obj.command(iface, "del")
        }
        (None, None) => unreachable!(),
    };
    let mut next = current.clone();
    match (from, to) {
        (Some(old), Some(new)) => {
            *next.iter_mut().find(|o| **o == old).ok_or("missing change target")? = new;
        }
        (Some(old), None) => next.retain(|o| o != &old),
        (None, Some(new)) => next.push(new),
        (None, None) => unreachable!(),
    }
    journal(Receipt {
        index,
        tree: current.clone(),
        pending: Some(next.clone()),
    })?;
    run_tc(&args).await?;
    *current = next;
    Ok(())
}

pub(crate) async fn reconcile_iface(
    iface: &str,
    index: u32,
    receipt: Option<&Receipt>,
    mut journal: impl FnMut(Receipt) -> Result<(), String>,
    plan: Option<&IfaceShaperPlan>,
) -> Result<Option<Receipt>, String> {
    let rows = managed_qdiscs(show("qdisc", iface, None).await?);
    let mut old = if available(iface, &rows).await? {
        Vec::new()
    } else {
        let owner = receipt.filter(|r| r.index == index).ok_or("unowned root qdisc")?;
        if let Some(next) = &owner.pending
            && verify(iface, next).await.is_ok()
        {
            next.clone()
        } else {
            verify(iface, &owner.tree).await?;
            owner.tree.clone()
        }
    };
    old.sort_by_key(Object::install_order);
    let default = match old.first() {
        Some(Root(id)) => *id,
        None => rand::random_range(0x1000..0xffff),
        _ => return Err("invalid root receipt".into()),
    };
    let new = match plan {
        Some(p) => objects(p, default)?,
        None => Vec::new(),
    };
    let mut current = old.clone();
    if old == new {
        return Ok(plan.map(|_| Receipt { index, tree: new, pending: None }));
    }
    let mut undo = Vec::new();
    for (from, to) in changes(&old, &new) {
        if let Err(err) =
            update(iface, index, &mut journal, &mut current, from.clone(), to.clone()).await
        {
            let rollback = async {
                verify(iface, &current).await?;
                for (a, b) in undo.into_iter().rev() {
                    update(iface, index, &mut journal, &mut current, a, b).await?;
                }
                verify(iface, &old).await?;
                journal(Receipt { index, tree: old, pending: None })
            }
            .await;
            return Err(format!("{err}; rollback: {rollback:?}"));
        }
        undo.push((to, from));
    }
    verify(iface, &new).await?;
    Ok(plan.map(|_| Receipt { index, tree: new, pending: None }))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn plan(links: Vec<LinkShaperSpec>) -> IfaceShaperPlan {
        IfaceShaperPlan {
            iface: "wan".into(),
            aggregate_kbps: 100_000,
            links,
        }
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
        assert!(matches!(ops[1].0, Some(Cake(_))));
        assert_eq!(ops[2].0, Some(Class(10, 100_000)));
        assert_eq!(changes(&b, &ab).last().unwrap().1, Some(Filter(10)));
    }

    #[test]
    fn refuse_foreign_or_incomplete_readback() {
        let row = serde_json::json!({"kind":"htb","root":true,"handle":"1:","options":{"default":"0xfff"}});
        assert!(check_rows(&[Root(0x1234)], vec![row.clone()]).is_err());
        assert!(check_rows(&[], vec![row.clone()]).is_err());
        assert!(check_rows(&[Root(0xfff), Filter(1)], vec![row]).is_err());
        assert!(!unconfigured(&[]));
        assert!(!unconfigured(&[serde_json::json!({"root":true,"handle":"0:"})]));
    }

    #[test]
    fn verify_fw_target_and_mask() {
        let mut row = serde_json::json!({
            "kind":"fw","chain":0,"protocol":"all","pref":10,
            "options":{"fw":{"mark":"0xa","mask":"0xffffffff"},"classid":"1:a"}
        });
        assert!(matches_object(&Filter(10), &row));
        row["options"]["classid"] = "1:b".into();
        assert!(!matches_object(&Filter(10), &row));
        row["options"]["classid"] = "1:a".into();
        row["options"]["fw"]["mask"] = "0xff".into();
        assert!(!matches_object(&Filter(10), &row));
    }

    #[test]
    fn reject_invalid_plan_before_any_writes() {
        for id in [0, 1024] {
            assert!(objects(&plan(vec![spec(id, 4000)]), 0xabcd).is_err());
        }
        let mut bad = spec(1, 4000);
        assert!(objects(&plan(vec![bad.clone(), bad.clone()]), 0xabcd).is_err());
        bad.mpu = 257;
        assert!(objects(&plan(vec![bad]), 0xabcd).is_err());
    }

    #[test]
    fn mq_requires_one_implicit_default_per_queue() {
        use serde_json::json;
        let classes = [
            json!({"class":"mq","root":true,"handle":":1"}),
            json!({"class":"mq","root":true,"handle":":2"}),
        ];
        let mut rows = vec![json!({"kind":"mq","root":true,"handle":"0:","options":{}})];
        for parent in [":2", ":1"] {
            rows.push(json!({"kind":"fq_codel","parent":parent,"handle":"0:","options":{
                "limit":10240,"flows":1024,"quantum":1514,"target":4999,"interval":99999,
                "memory_limit":33554432,"ecn":true,"drop_batch":64
            }}));
        }
        assert!(implicit_mq(&rows, &classes));
        assert!(!implicit_mq(&rows[..2], &classes));
        for (key, value) in [("kind", "cake"), ("handle", "2:"), ("parent", ":1")] {
            let mut other = rows.clone();
            other[1][key] = value.into();
            assert!(!implicit_mq(&other, &classes));
        }
        rows[1]["options"]["limit"] = 55.into();
        assert!(!implicit_mq(&rows, &classes));
    }

    #[test]
    fn htb_readback_excludes_statistics_but_checks_options() {
        let obj = Class(10, 4000);
        let row = serde_json::json!({"class":"htb","root":true,"handle":"1:a","rate":500000,
            "ceil":500000,"burst":1600,"cburst":1600,"prio":0,"quantum":50000,
            "linklayer":"ethernet","level":0,"mpu_rate":0,"mpu_ceil":0,
            "burst_cell":1,"cburst_cell":1,"stats":{"packets":1}});
        assert!(matches_object(&obj, &row));
        for key in ["prio", "burst", "cburst", "quantum"] {
            let mut other = row.clone();
            other[key] = 3.into();
            assert!(!matches_object(&obj, &other));
        }
        assert_eq!(burst(124999875), 1607);
    }
}
