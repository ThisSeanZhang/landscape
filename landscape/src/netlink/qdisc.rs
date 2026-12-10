//! WAN egress shaper dataplane, backed by the `tc` binary.
//!
//! Layout per egress iface:
//!
//! ```text
//! root 1: htb (default 1:fff)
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
use tokio::process::Command;

/// Root HTB qdisc handle. The default class is `1:fff` (minor 4095), which never
/// collides with the 1..=1023 chain range.
const ROOT: &str = "1:";
/// Leaf cake handles start here so they never collide with the root `1:`.
const LEAF_HANDLE_BASE: u16 = 0x100;

/// One link's shaper parameters (already resolved from config + WAN link).
#[derive(Debug, Clone, PartialEq, Eq)]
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
        DiffservMode::Diffserv3 => "diffserv3",
        DiffservMode::BestEffort => "besteffort",
    }
}

/// Build the ordered `tc` argument lists (without the leading `tc`) that install
/// the shaper tree for one iface.
pub fn plan_apply_commands(plan: &IfaceShaperPlan) -> Vec<Vec<String>> {
    let iface = &plan.iface;
    let agg = format!("{}kbit", plan.aggregate_kbps);
    let mut cmds: Vec<Vec<String>> = Vec::new();

    // Root + default class.
    cmds.push(
        ["qdisc", "replace", "dev", iface, "root", "handle", ROOT, "htb", "default", "0xfff"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    cmds.push(
        ["class", "replace", "dev", iface, "parent", ROOT, "classid", "1:fff", "htb", "rate"]
            .iter()
            .map(|s| s.to_string())
            .chain([agg.clone(), "ceil".to_string(), agg.clone()])
            .collect(),
    );

    for link in &plan.links {
        if link.chain_id == 0 {
            continue;
        }
        let cid = classid(link.chain_id);

        // Dispatcher class: rate/ceil = aggregate so HTB never bottlenecks
        // below the leaf cake (cake is the real per-link shaper).
        cmds.push(
            ["class", "replace", "dev", iface, "parent", ROOT, "classid", &cid, "htb", "rate"]
                .iter()
                .map(|s| s.to_string())
                .chain([agg.clone(), "ceil".to_string(), agg.clone()])
                .collect(),
        );

        // Leaf cake: shaping + overhead/MPU + diffserv + optional ack-filter/wash.
        let mut cake = vec![
            "qdisc".to_string(),
            "replace".to_string(),
            "dev".to_string(),
            iface.clone(),
            "parent".to_string(),
            cid.clone(),
            "handle".to_string(),
            leaf_handle(link.chain_id),
            "cake".to_string(),
            "bandwidth".to_string(),
            format!("{}kbit", link.egress_kbps),
            "overhead".to_string(),
            link.overhead.to_string(),
            "mpu".to_string(),
            link.mpu.to_string(),
            diffserv_arg(link.diffserv).to_string(),
        ];
        if link.ack_filter {
            cake.push("ack-filter".to_string());
        }
        if link.wash {
            cake.push("wash".to_string());
        }
        cmds.push(cake);

        // fw filter: skb->mark == chain id -> class. tc parses `pref`/`handle`
        // as base-0 integers, so pass decimal: a bare hex string like "a" is
        // rejected.
        let chain = link.chain_id.to_string();
        cmds.push(
            [
                "filter", "replace", "dev", iface, "parent", ROOT, "protocol", "all", "pref",
                &chain, "handle", &chain, "fw", "flowid", &cid,
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        );
    }

    cmds
}

/// Build the `tc` commands that tear the iface's shaper tree down. Deleting the
/// root qdisc removes its classes/leaves/filters; the clsact hook (ffff:) is a
/// separate qdisc and is untouched.
pub fn plan_teardown_commands(iface: &str) -> Vec<Vec<String>> {
    vec![vec![
        "qdisc".to_string(),
        "del".to_string(),
        "dev".to_string(),
        iface.to_string(),
        "root".to_string(),
    ]]
}

async fn run_tc(args: &[String]) -> Result<(), String> {
    let out = Command::new("tc")
        .args(args)
        .output()
        .await
        .map_err(|e| format!("spawn tc failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "tc {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Install (or replace) the shaper tree for one iface.
pub async fn apply_plan(plan: &IfaceShaperPlan) -> Result<(), String> {
    for args in plan_apply_commands(plan) {
        run_tc(&args).await?;
    }
    Ok(())
}

/// Remove the shaper tree from one iface. Missing root qdisc is not an error.
pub async fn teardown_iface(iface: &str) -> Result<(), String> {
    for args in plan_teardown_commands(iface) {
        // Best-effort: the iface may not have our root qdisc.
        let _ = run_tc(&args).await;
    }
    Ok(())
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

    #[test]
    fn apply_commands_match_layout() {
        let plan = IfaceShaperPlan {
            iface: "eth0".to_string(),
            aggregate_kbps: 200_000,
            links: vec![spec(3, 100_000), spec(4, 100_000)],
        };
        let cmds = plan_apply_commands(&plan);

        // root + default + (class, cake, filter) * 2
        assert_eq!(cmds.len(), 2 + 3 * 2);
        assert_eq!(cmds[0].join(" "), "qdisc replace dev eth0 root handle 1: htb default 0xfff");
        assert!(cmds[2].join(" ").contains("classid 1:3 htb rate 200000kbit"));
        let cake = cmds[3].join(" ");
        assert!(cake.contains("handle 103: cake bandwidth 100000kbit"));
        assert!(cake.contains("overhead 38"));
        assert!(cake.contains("mpu 84"));
        assert!(cake.contains("diffserv4"));
        assert!(cake.contains("ack-filter"));
        let filter = cmds[4].join(" ");
        assert_eq!(
            filter,
            "filter replace dev eth0 parent 1: protocol all pref 3 handle 3 fw flowid 1:3"
        );
    }

    #[test]
    fn filter_uses_decimal_pref_and_handle() {
        // tc parses pref/handle as base-0, so a hex classlike "a" would be
        // rejected; chain 10 must emit decimal "10" while classid stays hex.
        let plan = IfaceShaperPlan {
            iface: "eth0".to_string(),
            aggregate_kbps: 100_000,
            links: vec![spec(0xa, 100_000)],
        };
        let filter = plan_apply_commands(&plan).last().unwrap().join(" ");
        assert_eq!(
            filter,
            "filter replace dev eth0 parent 1: protocol all pref 10 handle 10 fw flowid 1:a"
        );
    }

    #[test]
    fn skips_unassigned_chain() {
        let plan = IfaceShaperPlan {
            iface: "eth0".to_string(),
            aggregate_kbps: 100_000,
            links: vec![spec(0, 100_000)],
        };
        // root + default only
        assert_eq!(plan_apply_commands(&plan).len(), 2);
    }
}
