//! `tc -j -d` command execution, typed JSON parsing, capability preflight, and
//! ownership verification.

use std::collections::BTreeMap;
use std::fmt;

use futures::stream::TryStreamExt;
use netlink_packet_core::{Nla, NlasIterator};
use netlink_packet_route::tc::{TcAttribute, TcHandle, TcOption};
use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::sync::OnceCell;

use super::model::{
    LEGACY_DEFAULT_MINOR, LinkShaperSpec, Object, ObjectKey, ObservedClassParams, ROOT,
    burst_bytes_matches_ticks, classid, diffserv_arg, expected_default_quantum,
    is_valid_1600_burst_ticks, leaf_handle,
};
use super::reconcile::IfaceIdentity;

/// Minimum `iproute2` version whose `q_htb.c` and `f_fw.c` emit complete JSON
/// (including `options.fw.{mark,mask}` introduced in `iproute2 v6.8`).
const MIN_IPROUTE2_VERSION: (u32, u32) = (6, 8);

/// Linux `TCA_HTB_PARMS` netlink attribute type (`<linux/pkt_sched.h>`).
const TCA_HTB_PARMS: u16 = 1;
/// Size of `struct tc_htb_opt` in `<linux/pkt_sched.h>` (2*12 + 5*4 = 44 B).
const TC_HTB_OPT_SIZE: usize = 44;

/// Known informational/read-only keys tolerated in HTB root `options`.
const HTB_ROOT_KNOWN_KEYS: &[&str] = &[
    "r2q",
    "default",
    "direct_qlen",
    "offload",
    "version",
    "ver",
    "direct_packets_stat",
    "direct_pkts",
];

/// Known semantic and read-only display keys tolerated in CAKE `options`.
/// Any key outside this list causes fail-closed rejection so unknown tuning
/// knobs attached externally are never overwritten silently.
const CAKE_KNOWN_KEYS: &[&str] = &[
    "bandwidth",
    "diffserv",
    "overhead",
    "mpu",
    "flowmode",
    "nat",
    "ingress",
    "split_gso",
    "rtt",
    "raw",
    "atm",
    "fwmark",
    "wash",
    "ack-filter",
    "autorate",
    "memlimit",
    // Informational / read-only display keys across iproute2 versions.
    "memory_limit",
    "memory_used",
    "capacity_estimate",
    "min_network_size",
    "max_network_size",
    "min_adj_len",
    "max_adj_len",
    "avg_hdr_offset",
    "version",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityStatus {
    Match,
    Gone,
    Changed(String),
    ProbeError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifyError {
    Transient(String),
    DeviceGone(String),
    IdentityChanged(String),
    Mismatch { reason: String, foreign_detected: bool },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(msg) => write!(f, "transient tc/netlink error: {msg}"),
            Self::DeviceGone(msg) => write!(f, "interface disappeared: {msg}"),
            Self::IdentityChanged(msg) => write!(f, "interface identity changed: {msg}"),
            Self::Mismatch { reason, .. } => f.write_str(reason),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TcExecError {
    /// Failed to spawn the `tc` subprocess (`ENOENT`/`EACCES`/etc.); guaranteed
    /// no kernel mutation occurred for this step.
    SpawnFailed(String),
    /// `tc` ran and exited non-zero (explicit rejection); this single netlink
    /// step did not commit its mutation.
    CommandFailed(String),
    /// `tc` timed out (or outcome is genuinely unknown); kernel may or may not
    /// have committed this step, so ownership cannot be assumed for rollback.
    TimedOut(String),
}

impl fmt::Display for TcExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpawnFailed(msg) | Self::CommandFailed(msg) | Self::TimedOut(msg) => {
                f.write_str(msg)
            }
        }
    }
}

#[async_trait::async_trait]
pub(crate) trait TcBackend: Send + Sync {
    async fn check_tc_support(&self) -> Result<(), String>;
    async fn verify_identity(&self, id: &IfaceIdentity) -> IdentityStatus;
    async fn run_tc(&self, args: &[String]) -> Result<Vec<u8>, TcExecError>;
    async fn show(
        &self,
        kind: &str,
        iface: &str,
        parent: Option<&str>,
    ) -> Result<Vec<Value>, VerifyError>;
    /// Read kernel-native `TCA_HTB_PARMS` `(buffer, cbuffer)` psched ticks for
    /// all top-level HTB classes under `1:` on `id`, keyed by handle (`"1:<hex>"`).
    async fn read_htb_class_ticks(
        &self,
        id: &IfaceIdentity,
    ) -> Result<BTreeMap<String, (u32, u32)>, VerifyError>;
}

pub(crate) struct RealTcBackend {
    tc_checked: OnceCell<()>,
}

impl Default for RealTcBackend {
    fn default() -> Self {
        Self { tc_checked: OnceCell::new() }
    }
}

impl RealTcBackend {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

async fn exec_tc_raw(args: &[String]) -> Result<Vec<u8>, TcExecError> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Command::new("tc").args(args).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| TcExecError::TimedOut(format!("tc {} timed out", args.join(" "))))?
    .map_err(|e| TcExecError::SpawnFailed(format!("spawn tc failed: {e}")))?;
    if !out.status.success() {
        return Err(TcExecError::CommandFailed(format!(
            "tc {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

#[async_trait::async_trait]
impl TcBackend for RealTcBackend {
    async fn check_tc_support(&self) -> Result<(), String> {
        self.tc_checked
            .get_or_try_init(|| async {
                let bytes = exec_tc_raw(&["-V".to_string()]).await.map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&bytes);
                validate_iproute2_version(&text)
            })
            .await
            .copied()
    }

    async fn verify_identity(&self, id: &IfaceIdentity) -> IdentityStatus {
        match crate::netlink::link::probe_iface_by_name(&id.name).await {
            Ok(Some(dev)) if dev.index == id.index => IdentityStatus::Match,
            Ok(Some(dev)) => IdentityStatus::Changed(format!(
                "interface '{}' ifindex changed from {} to {}",
                id.name, id.index, dev.index
            )),
            Ok(None) => match crate::netlink::link::probe_iface_by_index(id.index).await {
                Ok(None) => IdentityStatus::Gone,
                Ok(Some(renamed)) => IdentityStatus::Changed(format!(
                    "interface '{}' (ifindex {}) was renamed to '{}'",
                    id.name, id.index, renamed.iface_name
                )),
                Err(err) => IdentityStatus::ProbeError(err),
            },
            Err(err) => IdentityStatus::ProbeError(err),
        }
    }

    async fn run_tc(&self, args: &[String]) -> Result<Vec<u8>, TcExecError> {
        exec_tc_raw(args).await
    }

    async fn show(
        &self,
        kind: &str,
        iface: &str,
        parent: Option<&str>,
    ) -> Result<Vec<Value>, VerifyError> {
        let mut args = vec![
            "-j".to_string(),
            "-d".to_string(),
            kind.to_string(),
            "show".to_string(),
            "dev".to_string(),
            iface.to_string(),
        ];
        if let Some(id) = parent {
            args.push("parent".to_string());
            args.push(id.to_string());
        }
        let bytes = exec_tc_raw(&args).await.map_err(|e| VerifyError::Transient(e.to_string()))?;
        // Real `iproute2 -j` always emits valid JSON (including `[]` for empty
        // results). Treat blank/truncated stdout as a transient failure rather
        // than silently assuming an empty kernel state.
        serde_json::from_slice(&bytes)
            .map_err(|e| VerifyError::Transient(format!("invalid tc {kind} json output: {e}")))
    }

    async fn read_htb_class_ticks(
        &self,
        id: &IfaceIdentity,
    ) -> Result<BTreeMap<String, (u32, u32)>, VerifyError> {
        let handle = crate::netlink::handle::create_handle()
            .map_err(|e| VerifyError::Transient(format!("create netlink handle failed: {e}")))?;
        let mut classes = handle.traffic_class(id.index as i32).get().execute();
        let mut ticks = BTreeMap::new();
        loop {
            match classes.try_next().await {
                Ok(Some(msg)) => {
                    let h = msg.header.handle;
                    let p = msg.header.parent;
                    let is_root_child = p == TcHandle { major: 1, minor: 0 }
                        || p == TcHandle { major: 0xffff, minor: 0xffff };
                    if h.major != 1 || h.minor == 0 || !is_root_child {
                        continue;
                    }
                    let is_htb = msg
                        .attributes
                        .iter()
                        .any(|a| matches!(a, TcAttribute::Kind(k) if k == "htb"));
                    if !is_htb {
                        continue;
                    }
                    for attr in &msg.attributes {
                        let TcAttribute::Options(opts) = attr else {
                            continue;
                        };
                        for opt in opts {
                            let TcOption::Other(raw) = opt else {
                                continue;
                            };
                            let mut raw_buf = vec![0u8; raw.value_len()];
                            raw.emit_value(&mut raw_buf);
                            for nla in NlasIterator::new(&raw_buf) {
                                let Ok(nla) = nla else {
                                    continue;
                                };
                                if nla.kind() == TCA_HTB_PARMS
                                    && nla.value().len() >= TC_HTB_OPT_SIZE
                                {
                                    let buf = nla.value();
                                    let buffer =
                                        u32::from_ne_bytes(buf[24..28].try_into().unwrap());
                                    let cbuffer =
                                        u32::from_ne_bytes(buf[28..32].try_into().unwrap());
                                    ticks.insert(
                                        format!("{:x}:{:x}", h.major, h.minor),
                                        (buffer, cbuffer),
                                    );
                                }
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => {
                    return Err(VerifyError::DeviceGone(format!(
                        "interface '{}' (ifindex {}) disappeared during netlink tclass read",
                        id.name, id.index
                    )));
                }
                Err(err) => {
                    return Err(VerifyError::Transient(format!(
                        "netlink traffic_class dump for '{}' failed: {err}",
                        id.name
                    )));
                }
            }
        }
        Ok(ticks)
    }
}

pub(crate) fn parse_iproute2_version(output: &str) -> Option<(u32, u32)> {
    let idx = output.find("iproute2-")?;
    let rest = &output[idx + "iproute2-".len()..];
    let token = rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '.').next()?;
    let mut parts = token.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    Some((major, minor))
}

pub(crate) fn validate_iproute2_version(output: &str) -> Result<(), String> {
    if output.contains("iproute2-ss") {
        return Err(format!(
            "unsupported legacy tc binary ({}); iproute2 >= {}.{} is required for JSON verification",
            output.trim(),
            MIN_IPROUTE2_VERSION.0,
            MIN_IPROUTE2_VERSION.1
        ));
    }
    let Some(ver) = parse_iproute2_version(output) else {
        return Err(format!(
            "unrecognized tc version string ({}); iproute2 >= {}.{} is required for structured HTB/fw JSON output",
            output.trim(),
            MIN_IPROUTE2_VERSION.0,
            MIN_IPROUTE2_VERSION.1
        ));
    };
    if ver < MIN_IPROUTE2_VERSION {
        return Err(format!(
            "unsupported iproute2 {}.{} ({}); >= {}.{} is required for structured HTB/fw JSON output",
            ver.0,
            ver.1,
            output.trim(),
            MIN_IPROUTE2_VERSION.0,
            MIN_IPROUTE2_VERSION.1
        ));
    }
    Ok(())
}

/// Parse a flexible unsigned integer that `iproute2` may emit as either a JSON
/// number, a hex string (`"0x1234"`), or a decimal string (`"0"`).
pub(crate) fn parse_u64_flex(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

/// Parse an HTB default class minor (`"0x1234"`, `"1234"`, or numeric `4660`).
/// `iproute2` prints HTB `default` as hexadecimal (with or without `0x`).
fn parse_htb_default(value: &Value) -> Option<u16> {
    match value {
        Value::Number(n) => u16::try_from(n.as_u64()?).ok(),
        Value::String(s) => {
            let trimmed = s.trim();
            let hex = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            u16::from_str_radix(hex, 16).ok()
        }
        _ => None,
    }
}

fn parse_u32_flex(value: &Value) -> Option<u32> {
    u32::try_from(parse_u64_flex(value)?).ok()
}

fn parse_i64_flex(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRootHtb {
    pub r2q: u32,
    pub default_minor: u16,
    pub direct_qlen: Option<u32>,
    pub offload: bool,
    pub has_unknown_options: bool,
}

impl ParsedRootHtb {
    pub(crate) fn parse(row: &Value) -> Option<Self> {
        if row.get("root").and_then(Value::as_bool) != Some(true)
            || row.get("kind").and_then(Value::as_str) != Some("htb")
            || row.get("handle").and_then(Value::as_str) != Some(ROOT)
        {
            return None;
        }
        let opts = row.get("options")?.as_object()?;
        let r2q = parse_u32_flex(opts.get("r2q")?)?;
        let default_minor = parse_htb_default(opts.get("default")?)?;
        let direct_qlen = opts.get("direct_qlen").and_then(parse_u32_flex);
        // `iproute2` `q_htb.c` emits `"offload": null` via `print_null` when
        // hardware offload is enabled. Any present non-`false` value means on.
        let offload = match opts.get("offload") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => true,
        };
        let has_unknown_options = opts.keys().any(|k| !HTB_ROOT_KNOWN_KEYS.contains(&k.as_str()));
        Some(Self {
            r2q,
            default_minor,
            direct_qlen,
            offload,
            has_unknown_options,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHtbClass {
    pub handle: String,
    pub rate: u64,
    pub ceil: u64,
    pub burst: u64,
    pub cburst: u64,
    pub prio: u32,
    pub level: u32,
    pub quantum: Option<u64>,
    pub linklayer: Option<String>,
    pub mpu_rate: u32,
    pub mpu_ceil: u32,
    pub burst_cell: Option<u32>,
    pub cburst_cell: Option<u32>,
    pub overhead: Option<i64>,
}

impl ParsedHtbClass {
    pub(crate) fn parse(row: &Value) -> Option<Self> {
        if row.get("class").and_then(Value::as_str) != Some("htb") {
            return None;
        }
        let top_level = row.get("root").and_then(Value::as_bool) == Some(true)
            || row.get("parent").and_then(Value::as_str) == Some(ROOT);
        if !top_level {
            return None;
        }
        let handle = row.get("handle")?.as_str()?.to_string();
        let rate = parse_u64_flex(row.get("rate")?)?;
        let ceil = parse_u64_flex(row.get("ceil")?)?;
        let burst = parse_u64_flex(row.get("burst")?)?;
        let cburst = parse_u64_flex(row.get("cburst")?)?;
        let prio = parse_u32_flex(row.get("prio")?)?;
        let level = parse_u32_flex(row.get("level")?)?;
        let quantum = row.get("quantum").and_then(parse_u64_flex);
        let linklayer = row.get("linklayer").and_then(Value::as_str).map(String::from);
        let mpu_rate = row.get("mpu_rate").and_then(parse_u32_flex).unwrap_or(0);
        let mpu_ceil = row.get("mpu_ceil").and_then(parse_u32_flex).unwrap_or(0);
        let burst_cell = row.get("burst_cell").and_then(parse_u32_flex);
        let cburst_cell = row.get("cburst_cell").and_then(parse_u32_flex);
        let overhead = row.get("overhead").and_then(parse_i64_flex);
        Some(Self {
            handle,
            rate,
            ceil,
            burst,
            cburst,
            prio,
            level,
            quantum,
            linklayer,
            mpu_rate,
            mpu_ceil,
            burst_cell,
            cburst_cell,
            overhead,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedCakeQdisc {
    pub handle: String,
    pub parent: String,
    pub bandwidth: u64,
    pub diffserv: String,
    pub overhead: i64,
    pub mpu: u64,
    pub flowmode: String,
    pub nat: bool,
    pub ingress: bool,
    pub split_gso: bool,
    pub rtt: u64,
    pub raw: bool,
    pub atm: String,
    pub fwmark: u32,
    pub wash: bool,
    pub ack_filter: String,
    pub autorate: bool,
    pub memlimit: Option<u64>,
    pub has_unknown_options: bool,
}

impl ParsedCakeQdisc {
    pub(crate) fn parse(row: &Value) -> Option<Self> {
        if row.get("kind").and_then(Value::as_str) != Some("cake") {
            return None;
        }
        let handle = row.get("handle")?.as_str()?.to_string();
        let parent = row.get("parent")?.as_str()?.to_string();
        let opts: &Map<String, Value> = row.get("options")?.as_object()?;
        let bandwidth = parse_u64_flex(opts.get("bandwidth")?)?;
        let diffserv = opts.get("diffserv")?.as_str()?.to_string();
        let overhead = parse_i64_flex(opts.get("overhead")?)?;
        let mpu = match opts.get("mpu") {
            Some(v) => parse_u64_flex(v)?,
            None => 0,
        };
        let flowmode = opts.get("flowmode")?.as_str()?.to_string();
        let nat = opts.get("nat").and_then(Value::as_bool).unwrap_or(false);
        let ingress = opts.get("ingress").and_then(Value::as_bool).unwrap_or(false);
        let split_gso = opts.get("split_gso").and_then(Value::as_bool).unwrap_or(true);
        let rtt = parse_u64_flex(opts.get("rtt")?)?;
        let raw = opts.get("raw").and_then(Value::as_bool).unwrap_or(false);
        let atm = opts.get("atm").and_then(Value::as_str).unwrap_or("noatm").to_string();
        let fwmark = match opts.get("fwmark") {
            Some(v) => parse_u32_flex(v)?,
            None => 0,
        };
        let wash = opts.get("wash").and_then(Value::as_bool).unwrap_or(false);
        let ack_filter = opts.get("ack-filter")?.as_str()?.to_string();
        // `iproute2` `q_cake.c` emits `"autorate": "autorate-ingress"` when
        // enabled. Treat any non-false, non-null value (other than explicit
        // `"disabled"` / `"none"`) as enabled so it fails closed.
        let autorate = match opts.get("autorate") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => !s.is_empty() && s != "disabled" && s != "none",
            Some(_) => true,
        };
        let memlimit = opts.get("memlimit").and_then(parse_u64_flex);
        let has_unknown_options = opts.keys().any(|k| !CAKE_KNOWN_KEYS.contains(&k.as_str()));
        Some(Self {
            handle,
            parent,
            bandwidth,
            diffserv,
            overhead,
            mpu,
            flowmode,
            nat,
            ingress,
            split_gso,
            rtt,
            raw,
            atm,
            fwmark,
            wash,
            ack_filter,
            autorate,
            memlimit,
            has_unknown_options,
        })
    }

    fn matches_spec(&self, link: &LinkShaperSpec) -> bool {
        let expected_ack = if link.ack_filter { "enabled" } else { "disabled" };
        !self.has_unknown_options
            && self.handle == leaf_handle(link.chain_id)
            && self.parent == classid(link.chain_id)
            && self.bandwidth == u64::from(link.egress_kbps) * 125
            && self.diffserv == diffserv_arg(link.diffserv)
            && self.overhead == i64::from(link.overhead)
            && self.mpu == u64::from(link.mpu)
            && self.flowmode == "triple-isolate"
            && !self.nat
            && !self.ingress
            && self.split_gso
            && self.rtt == 100_000
            && !self.raw
            && self.atm == "noatm"
            && self.fwmark == 0
            && self.wash == link.wash
            && self.ack_filter == expected_ack
            && !self.autorate
            && self.memlimit.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFwFilter {
    pub pref: u32,
    pub mark: u32,
    pub mask: u32,
    pub classid: String,
    pub has_indev: bool,
    pub has_actions: bool,
}

impl ParsedFwFilter {
    pub(crate) fn parse(row: &Value) -> Option<Self> {
        if row.get("kind").and_then(Value::as_str) != Some("fw")
            || row.get("protocol").and_then(Value::as_str) != Some("all")
            || parse_u32_flex(row.get("chain")?) != Some(0)
        {
            return None;
        }
        let pref = parse_u32_flex(row.get("pref")?)?;
        let opts = row.get("options")?.as_object()?;
        let fw = opts.get("fw")?.as_object()?;
        let mark = parse_u32_flex(fw.get("mark")?)?;
        let mask = parse_u32_flex(fw.get("mask")?)?;
        let classid = opts.get("classid")?.as_str()?.to_string();
        let has_indev = opts.get("indev").is_some();
        let has_actions = match opts.get("actions") {
            None => false,
            Some(Value::Array(arr)) => !arr.is_empty(),
            Some(_) => true,
        };
        Some(Self { pref, mark, mask, classid, has_indev, has_actions })
    }
}

/// Try to match `obj` against a single parsed `tc -j -d` row. On match, returns
/// the canonical `Object` populated with observed runtime attributes
/// (`direct_qlen` for `Root`, kernel `TCA_HTB_PARMS` ticks + `quantum` for `Class`).
pub(crate) fn match_and_capture_object(
    obj: &Object,
    row: &Value,
    htb_ticks: Option<&BTreeMap<String, (u32, u32)>>,
) -> Option<Object> {
    match obj {
        Object::Root { default, direct_qlen } => {
            let parsed = ParsedRootHtb::parse(row)?;
            if parsed.has_unknown_options
                || parsed.offload
                || parsed.r2q != 10
                || parsed.default_minor != *default
            {
                return None;
            }
            let captured_qlen = match (direct_qlen, parsed.direct_qlen) {
                (Some(expected), Some(actual)) if actual == *expected => Some(actual),
                (Some(_), _) => return None,
                (None, actual) => actual,
            };
            Some(Object::Root { default: *default, direct_qlen: captured_qlen })
        }
        Object::Class { id, rate_kbps, observed } => {
            let parsed = ParsedHtbClass::parse(row)?;
            let bytes = u64::from(*rate_kbps) * 125;
            if bytes == 0
                || parsed.handle != classid(*id)
                || parsed.rate != bytes
                || parsed.ceil != bytes
                || parsed.prio != 0
                || parsed.level != 0
                || parsed.mpu_rate != 0
                || parsed.mpu_ceil != 0
                || parsed.linklayer.as_deref().is_some_and(|ll| ll != "ethernet")
                || parsed.burst_cell.is_some_and(|c| c != 1)
                || parsed.cburst_cell.is_some_and(|c| c != 1)
                || parsed.overhead.is_some_and(|o| o != 0)
            {
                return None;
            }
            let (buffer_ticks, cbuffer_ticks) =
                htb_ticks.and_then(|map| map.get(&parsed.handle).copied())?;
            let captured = match observed {
                Some(obs) => {
                    if buffer_ticks != obs.buffer_ticks
                        || cbuffer_ticks != obs.cbuffer_ticks
                        || parsed.quantum != obs.quantum
                        || !burst_bytes_matches_ticks(bytes, obs.buffer_ticks, parsed.burst)
                        || !burst_bytes_matches_ticks(bytes, obs.cbuffer_ticks, parsed.cburst)
                    {
                        return None;
                    }
                    obs.clone()
                }
                None => {
                    if buffer_ticks != cbuffer_ticks
                        || !is_valid_1600_burst_ticks(bytes, buffer_ticks)
                        || !burst_bytes_matches_ticks(bytes, buffer_ticks, parsed.burst)
                        || !burst_bytes_matches_ticks(bytes, cbuffer_ticks, parsed.cburst)
                    {
                        return None;
                    }
                    if let Some(q) = parsed.quantum
                        && q != expected_default_quantum(bytes)
                    {
                        return None;
                    }
                    ObservedClassParams {
                        buffer_ticks,
                        cbuffer_ticks,
                        quantum: parsed.quantum,
                    }
                }
            };
            Some(Object::Class {
                id: *id,
                rate_kbps: *rate_kbps,
                observed: Some(captured),
            })
        }
        Object::Cake(link) => {
            let parsed = ParsedCakeQdisc::parse(row)?;
            if parsed.matches_spec(link) { Some(Object::Cake(link.clone())) } else { None }
        }
        Object::Filter(id) => {
            let parsed = ParsedFwFilter::parse(row)?;
            if parsed.pref == u32::from(*id)
                && parsed.mark == u32::from(*id)
                && parsed.mask == 0xffff_ffff
                && parsed.classid == classid(*id)
                && !parsed.has_indev
                && !parsed.has_actions
            {
                Some(Object::Filter(*id))
            } else {
                None
            }
        }
    }
}

pub(crate) fn managed_qdiscs(mut rows: Vec<Value>) -> Vec<Value> {
    rows.retain(|r| !matches!(r["kind"].as_str(), Some("clsact" | "ingress")));
    rows
}

/// Detect a legacy unmanaged `1:` HTB root using the pre-reconciler fixed
/// default minor `0xfff` so upgrade operators receive an actionable message.
pub(crate) fn has_legacy_root_htb(rows: &[Value]) -> bool {
    rows.iter().any(|r| {
        ParsedRootHtb::parse(r).is_some_and(|root| root.default_minor == LEGACY_DEFAULT_MINOR)
    })
}

pub(crate) fn unconfigured(rows: &[Value], device_confirmed_present: bool) -> bool {
    if rows.is_empty() {
        return device_confirmed_present;
    }
    matches!(rows, [r] if r["root"] == true && r["handle"] == "0:"
        && matches!(r["kind"].as_str(), Some("noqueue" | "pfifo_fast" | "fq_codel" | "fq")))
}

/// Only the kernel-created `mq` layout whose implicit default leaves all keep
/// handle `0:`. Manual `mq` hierarchies or non-default children fail closed.
pub(crate) fn implicit_mq(rows: &[Value], classes: &[Value]) -> bool {
    if classes.is_empty() || rows.is_empty() || rows.len() > classes.len() + 1 {
        return false;
    }
    let root_ok = rows
        .iter()
        .filter(|r| {
            let opts_empty = match r.get("options") {
                None => true,
                Some(Value::Object(m)) => m.is_empty(),
                Some(_) => false,
            };
            r["root"] == true && r["kind"] == "mq" && r["handle"] == "0:" && opts_empty
        })
        .count()
        == 1;
    if !root_ok {
        return false;
    }
    let active_queues = rows.len() - 1;
    let classes_ok = (1..=classes.len()).all(|i| {
        let id = format!(":{i:x}");
        classes.iter().any(|c| c["class"] == "mq" && c["root"] == true && c["handle"] == id)
    });
    if !classes_ok {
        return false;
    }
    (1..=active_queues).all(|i| {
        let id = format!(":{i:x}");
        rows.iter().any(|r| {
            r["parent"] == id
                && r["handle"] == "0:"
                && matches!(r["kind"].as_str(), Some("noqueue" | "pfifo_fast" | "fq_codel" | "fq"))
        })
    })
}

pub(crate) async fn available(
    backend: &dyn TcBackend,
    iface: &str,
    rows: &[Value],
    device_confirmed_present: bool,
) -> Result<bool, VerifyError> {
    if rows.iter().any(|r| r["kind"] == "mq") {
        return Ok(implicit_mq(rows, &backend.show("class", iface, None).await?));
    }
    Ok(unconfigured(rows, device_confirmed_present))
}

fn row_signals_foreign(obj: &Object, row: &Value) -> bool {
    match obj {
        Object::Root { default, .. } => match ParsedRootHtb::parse(row) {
            Some(parsed) => {
                parsed.has_unknown_options || parsed.offload || parsed.default_minor != *default
            }
            None => row.get("root").and_then(Value::as_bool) == Some(true),
        },
        Object::Cake(link) => match ParsedCakeQdisc::parse(row) {
            Some(parsed) => {
                parsed.handle == leaf_handle(link.chain_id)
                    && (parsed.has_unknown_options
                        || parsed.autorate
                        || parsed.memlimit.is_some()
                        || parsed.nat
                        || parsed.ingress
                        || parsed.raw
                        || parsed.fwmark != 0
                        || parsed.atm != "noatm")
            }
            None => {
                row.get("handle").and_then(Value::as_str)
                    == Some(leaf_handle(link.chain_id).as_str())
            }
        },
        Object::Class { id, .. } => match ParsedHtbClass::parse(row) {
            Some(parsed) => {
                parsed.handle == classid(*id)
                    && (parsed.prio != 0
                        || parsed.level != 0
                        || parsed.overhead.is_some_and(|o| o != 0)
                        || parsed.mpu_rate != 0
                        || parsed.mpu_ceil != 0)
            }
            None => row.get("handle").and_then(Value::as_str) == Some(classid(*id).as_str()),
        },
        Object::Filter(id) => match ParsedFwFilter::parse(row) {
            Some(parsed) => {
                parsed.pref == u32::from(*id)
                    && (parsed.has_indev || parsed.has_actions || parsed.mask != 0xffff_ffff)
            }
            None => false,
        },
    }
}

pub(crate) fn check_and_capture_rows(
    tree: &[Object],
    mut rows: Vec<Value>,
    htb_ticks: &BTreeMap<String, (u32, u32)>,
) -> Result<Vec<Object>, VerifyError> {
    let mut captured = Vec::with_capacity(tree.len());
    let mut missing: Vec<(&Object, bool)> = Vec::new();

    for obj in tree {
        if let Some(i) =
            rows.iter().position(|r| match_and_capture_object(obj, r, Some(htb_ticks)).is_some())
        {
            let row = rows.swap_remove(i);
            let cap = match_and_capture_object(obj, &row, Some(htb_ticks))
                .expect("matched row must capture");
            captured.push(cap);
        } else {
            let foreign = rows.iter().any(|r| row_signals_foreign(obj, r));
            missing.push((obj, foreign));
        }
    }

    if !missing.is_empty() {
        let extra_rows = rows.len() > missing.len();
        let any_foreign = extra_rows || missing.iter().any(|(_, f)| *f);
        let keys: Vec<_> = missing.iter().map(|(o, _)| format!("{:?}", o.key())).collect();
        return Err(VerifyError::Mismatch {
            reason: format!("missing or changed tc objects [{}]", keys.join(", ")),
            foreign_detected: any_foreign,
        });
    }

    if !rows.is_empty() {
        return Err(VerifyError::Mismatch {
            reason: format!(
                "unexpected {} foreign tc object(s), refusing to modify tree",
                rows.len()
            ),
            foreign_detected: true,
        });
    }

    Ok(captured)
}

pub(crate) async fn verify_identity_or_err(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
) -> Result<(), VerifyError> {
    match backend.verify_identity(id).await {
        IdentityStatus::Match => Ok(()),
        IdentityStatus::Gone => Err(VerifyError::DeviceGone(format!(
            "interface '{}' (ifindex {}) does not exist",
            id.name, id.index
        ))),
        IdentityStatus::Changed(reason) => Err(VerifyError::IdentityChanged(reason)),
        IdentityStatus::ProbeError(err) => Err(VerifyError::Transient(err)),
    }
}

/// Capture runtime attributes for a single newly added or changed `Root` or
/// `Class` right after its `tc` command completes.
pub(crate) async fn capture_installed_object(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    obj: &Object,
) -> Result<Object, VerifyError> {
    match obj {
        Object::Root { .. } => {
            let rows = managed_qdiscs(backend.show("qdisc", &id.name, None).await?);
            for row in &rows {
                if let Some(captured) = match_and_capture_object(obj, row, None) {
                    return Ok(captured);
                }
            }
            let foreign = rows.iter().any(|r| row_signals_foreign(obj, r));
            Err(VerifyError::Mismatch {
                reason: format!("installed root HTB qdisc did not match readback: {rows:?}"),
                foreign_detected: foreign,
            })
        }
        Object::Class { id: class_minor, .. } => {
            let htb_ticks = backend.read_htb_class_ticks(id).await?;
            let rows = backend.show("class", &id.name, Some(ROOT)).await?;
            for row in &rows {
                if let Some(captured) = match_and_capture_object(obj, row, Some(&htb_ticks)) {
                    return Ok(captured);
                }
            }
            let foreign = rows.iter().any(|r| row_signals_foreign(obj, r));
            Err(VerifyError::Mismatch {
                reason: format!(
                    "installed HTB class {} did not match readback",
                    classid(*class_minor)
                ),
                foreign_detected: foreign,
            })
        }
        other => Ok(other.clone()),
    }
}

pub(crate) async fn check_child_filters(
    backend: &dyn TcBackend,
    iface: &str,
    tree: &[Object],
    deleting: Option<&Object>,
) -> Result<(), VerifyError> {
    for obj in tree {
        match obj {
            Object::Class { id, .. } if deleting.is_none_or(|target| target.key() == obj.key()) => {
                if !backend.show("filter", iface, Some(&classid(*id))).await?.is_empty() {
                    return Err(VerifyError::Mismatch {
                        reason: format!("unexpected filters on class {}", classid(*id)),
                        foreign_detected: true,
                    });
                }
            }
            Object::Cake(link) if deleting.is_none_or(|target| target.key() == obj.key()) => {
                let handle = leaf_handle(link.chain_id);
                if !backend.show("filter", iface, Some(&handle)).await?.is_empty() {
                    return Err(VerifyError::Mismatch {
                        reason: format!("unexpected filters on cake leaf {handle}"),
                        foreign_detected: true,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Verify that the live kernel TC state on `id` matches `tree`, returning the
/// canonical tree with any newly observed runtime fields populated.
pub(crate) async fn verify_tree(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    tree: &[Object],
    deleting: Option<&Object>,
) -> Result<Vec<Object>, VerifyError> {
    verify_identity_or_err(backend, id).await?;
    let mut rows = managed_qdiscs(backend.show("qdisc", &id.name, None).await?);
    if tree.is_empty() {
        if available(backend, &id.name, &rows, true).await? {
            return Ok(Vec::new());
        }
        return Err(VerifyError::Mismatch {
            reason: "unrecognized root qdisc on interface expected to be unconfigured".into(),
            foreign_detected: true,
        });
    }

    let root_obj = tree.iter().find(|o| matches!(o, Object::Root { .. }));
    let Some(root_obj) = root_obj else {
        return Err(VerifyError::Mismatch {
            reason: "invalid receipt tree without root HTB object".into(),
            foreign_detected: false,
        });
    };
    if !rows.iter().any(|r| match_and_capture_object(root_obj, r, None).is_some()) {
        let foreign = rows.iter().any(|r| row_signals_foreign(root_obj, r))
            || rows.iter().any(|r| r.get("root").and_then(Value::as_bool) == Some(true));
        return Err(VerifyError::Mismatch {
            reason: "unrecognized or modified root qdisc".into(),
            foreign_detected: foreign,
        });
    }

    let htb_ticks = backend.read_htb_class_ticks(id).await?;
    // Unscoped class dumps also include transient CAKE flows after the first packet.
    rows.extend(backend.show("class", &id.name, Some(ROOT)).await?);
    // iproute2 emits a header (no options) and a detail row for each fw filter.
    for row in backend.show("filter", &id.name, Some(ROOT)).await? {
        if row.get("options").is_none()
            && row["kind"] == "fw"
            && row["protocol"] == "all"
            && parse_u32_flex(&row["chain"]) == Some(0)
            && tree
                .iter()
                .any(|o| matches!(o, Object::Filter(fid) if parse_u32_flex(&row["pref"]) == Some(u32::from(*fid))))
        {
            continue;
        }
        rows.push(row);
    }

    let captured = check_and_capture_rows(tree, rows, &htb_ticks)?;
    check_child_filters(backend, &id.name, &captured, deleting).await?;
    Ok(captured)
}

/// Snapshot of live kernel TC objects proven to belong strictly to this
/// transaction's `{old, new}` candidate states, with zero foreign objects or
/// root/class/cake-leaf filters.
#[derive(Debug, Clone)]
pub(crate) struct RollbackSnapshot {
    pub present: BTreeMap<ObjectKey, Object>,
}

/// Strict pre-rollback ownership audit (P0-315-03):
/// Proves that EVERY live qdisc, HTB class, root filter, class child filter,
/// and CAKE leaf filter belongs to the transaction's known `{old, new}` states.
/// Any third-party modification (e.g., altered CAKE bandwidth/wash/diffserv,
/// unexpected filter, or foreign root) fails closed with `foreign_detected: true`
/// so rollback halts conservatively without overwriting third-party state.
pub(crate) async fn verify_rollback_ownership(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    allowed: &BTreeMap<ObjectKey, Vec<Object>>,
    allow_unconfigured: bool,
) -> Result<RollbackSnapshot, VerifyError> {
    verify_identity_or_err(backend, id).await?;
    let qdiscs = managed_qdiscs(backend.show("qdisc", &id.name, None).await?);

    let root_candidates = allowed.get(&ObjectKey::Root);
    let has_owned_root = root_candidates.is_some_and(|cands| {
        qdiscs
            .iter()
            .any(|row| cands.iter().any(|cand| match_and_capture_object(cand, row, None).is_some()))
    });

    if !has_owned_root {
        if allow_unconfigured && available(backend, &id.name, &qdiscs, true).await? {
            return Ok(RollbackSnapshot { present: BTreeMap::new() });
        }
        return Err(VerifyError::Mismatch {
            reason: "root qdisc cannot be attributed to this transaction during rollback audit"
                .into(),
            foreign_detected: true,
        });
    }

    let htb_ticks = backend.read_htb_class_ticks(id).await?;
    let mut rows = qdiscs;
    rows.extend(backend.show("class", &id.name, Some(ROOT)).await?);

    for row in backend.show("filter", &id.name, Some(ROOT)).await? {
        if row.get("options").is_none()
            && row["kind"] == "fw"
            && row["protocol"] == "all"
            && parse_u32_flex(&row["chain"]) == Some(0)
            && parse_u32_flex(&row["pref"])
                .and_then(|p| u16::try_from(p).ok())
                .is_some_and(|fid| allowed.contains_key(&ObjectKey::Filter(fid)))
        {
            continue;
        }
        rows.push(row);
    }

    let mut present: BTreeMap<ObjectKey, Object> = BTreeMap::new();
    for row in &rows {
        let mut matched: Option<(ObjectKey, Object)> = None;
        for (&key, cands) in allowed {
            if present.contains_key(&key) {
                continue;
            }
            for cand in cands {
                if let Some(cap) = match_and_capture_object(cand, row, Some(&htb_ticks)) {
                    matched = Some((key, cap));
                    break;
                }
            }
            if matched.is_some() {
                break;
            }
        }
        let Some((key, cap)) = matched else {
            return Err(VerifyError::Mismatch {
                reason: format!(
                    "live kernel object cannot be attributed to this transaction (external modification): {row}"
                ),
                foreign_detected: true,
            });
        };
        present.insert(key, cap);
    }

    let live_objs: Vec<Object> = present.values().cloned().collect();
    check_child_filters(backend, &id.name, &live_objs, None).await?;
    Ok(RollbackSnapshot { present })
}
