//! Kernel TC netlink attribute (NLA) codecs for HTB, CAKE, and `fw` filters.
//!
//! Layout constants mirror `<linux/pkt_sched.h>` and `<linux/pkt_cls.h>`.

use std::sync::OnceLock;

use landscape_common::domain::wan::shaper::DiffservMode;
use netlink_packet_core::{DefaultNla, Nla, NlasIterator};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::tc::{TcAttribute, TcHandle, TcMessage, TcOption};

use super::model::{
    LEAF_HANDLE_BASE, LinkShaperSpec, Object, ROOT_HTB_DEFAULT_MINOR, ROOT_HTB_MAJOR,
};

// ---- Common TC handles & constants ----

pub(crate) const ROOT_HTB_HANDLE: TcHandle = TcHandle { major: ROOT_HTB_MAJOR, minor: 0 };
pub(crate) const ETH_P_ALL: u16 = libc::ETH_P_ALL as u16;

// `<linux/pkt_sched.h>` linklayer constants.
pub(crate) const TC_LINKLAYER_MASK: u8 = 0x0f;
pub(crate) const TC_LINKLAYER_UNAWARE: u8 = 0;
pub(crate) const TC_LINKLAYER_ETHERNET: u8 = 1;

// ---- HTB (`<linux/pkt_sched.h>`) ----

pub(crate) const TC_HTB_PROTOVER: u32 = 3;
pub(crate) const HTB_DEFAULT_R2Q: u32 = 10;

pub(crate) const TCA_HTB_PARMS: u16 = 1;
pub(crate) const TCA_HTB_INIT: u16 = 2;
pub(crate) const TCA_HTB_CTAB: u16 = 3;
pub(crate) const TCA_HTB_RTAB: u16 = 4;
pub(crate) const TCA_HTB_DIRECT_QLEN: u16 = 5;
pub(crate) const TCA_HTB_RATE64: u16 = 6;
pub(crate) const TCA_HTB_CEIL64: u16 = 7;
pub(crate) const TCA_HTB_PAD: u16 = 8;
pub(crate) const TCA_HTB_OFFLOAD: u16 = 9;

/// Size of `struct tc_htb_glob` (5 * u32 = 20 B).
pub(crate) const TC_HTB_GLOB_SIZE: usize = 20;
/// Size of `struct tc_htb_opt` (2 * 12 + 5 * 4 = 44 B).
pub(crate) const TC_HTB_OPT_SIZE: usize = 44;

// ---- CAKE (`<linux/pkt_sched.h>`) ----

pub(crate) const TCA_CAKE_PAD: u16 = 1;
pub(crate) const TCA_CAKE_BASE_RATE64: u16 = 2;
pub(crate) const TCA_CAKE_DIFFSERV_MODE: u16 = 3;
pub(crate) const TCA_CAKE_ATM: u16 = 4;
pub(crate) const TCA_CAKE_FLOW_MODE: u16 = 5;
pub(crate) const TCA_CAKE_OVERHEAD: u16 = 6;
pub(crate) const TCA_CAKE_RTT: u16 = 7;
pub(crate) const TCA_CAKE_TARGET: u16 = 8;
pub(crate) const TCA_CAKE_AUTORATE: u16 = 9;
pub(crate) const TCA_CAKE_MEMORY: u16 = 10;
pub(crate) const TCA_CAKE_NAT: u16 = 11;
pub(crate) const TCA_CAKE_RAW: u16 = 12;
pub(crate) const TCA_CAKE_WASH: u16 = 13;
pub(crate) const TCA_CAKE_MPU: u16 = 14;
pub(crate) const TCA_CAKE_INGRESS: u16 = 15;
pub(crate) const TCA_CAKE_ACK_FILTER: u16 = 16;
pub(crate) const TCA_CAKE_SPLIT_GSO: u16 = 17;
pub(crate) const TCA_CAKE_FWMARK: u16 = 18;

pub(crate) const CAKE_DIFFSERV_DIFFSERV4: u32 = 1;
pub(crate) const CAKE_DIFFSERV_BESTEFFORT: u32 = 3;

pub(crate) const CAKE_FLOW_TRIPLE: u32 = 7;
pub(crate) const CAKE_ATM_NONE: u32 = 0;
pub(crate) const CAKE_ACK_NONE: u32 = 0;
pub(crate) const CAKE_ACK_FILTER: u32 = 1;

// ---- `fw` filter (`<linux/pkt_cls.h>`) ----

pub(crate) const TCA_FW_CLASSID: u16 = 1;
pub(crate) const TCA_FW_POLICE: u16 = 2;
pub(crate) const TCA_FW_INDEV: u16 = 3;
pub(crate) const TCA_FW_ACT: u16 = 4;
pub(crate) const TCA_FW_MASK: u16 = 5;

// ---- /proc/net/psched ----

const DEFAULT_TICK_IN_USEC: f64 = 15.625;

/// Read `tick_in_usec` from `/proc/net/psched` once (`t2us / us2t`), falling
/// back to Linux's standard 64 ns clock (`1000.0 / 64.0 = 15.625`).
pub(crate) fn psched_tick_in_usec() -> f64 {
    static TICK_IN_USEC: OnceLock<f64> = OnceLock::new();
    *TICK_IN_USEC.get_or_init(|| {
        std::fs::read_to_string("/proc/net/psched")
            .ok()
            .and_then(|s| parse_psched_tick_in_usec(&s))
            .unwrap_or(DEFAULT_TICK_IN_USEC)
    })
}

pub(crate) fn parse_psched_tick_in_usec(contents: &str) -> Option<f64> {
    let mut parts = contents.split_whitespace();
    let t2us = u32::from_str_radix(parts.next()?, 16).ok()?;
    let us2t = u32::from_str_radix(parts.next()?, 16).ok()?;
    if t2us == 0 || us2t == 0 {
        return None;
    }
    Some(f64::from(t2us) / f64::from(us2t))
}

/// Compute kernel psched ticks for transmitting `size` bytes at `bytes_per_sec`,
/// matching `iproute2 >= v6.16` (`tc_calc_xmittime`).
pub(crate) fn tc_calc_xmittime(bytes_per_sec: u64, size: u64) -> u32 {
    if bytes_per_sec == 0 {
        return 0;
    }
    let tick_in_usec = psched_tick_in_usec();
    let xmit_us = 1_000_000.0 * (size as f64 / bytes_per_sec as f64);
    (xmit_us * tick_in_usec).ceil() as u32
}

pub(crate) fn encode_filter_info(prio: u16, protocol: u16) -> u32 {
    (u32::from(prio) << 16) | u32::from(protocol.to_be())
}

pub(crate) fn decode_filter_info(info: u32) -> (u16, u16) {
    let prio = (info >> 16) as u16;
    let protocol = u16::from_be((info & 0xffff) as u16);
    (prio, protocol)
}

pub(crate) fn diffserv_to_u32(mode: DiffservMode) -> u32 {
    match mode {
        DiffservMode::Diffserv4 => CAKE_DIFFSERV_DIFFSERV4,
        DiffservMode::BestEffort => CAKE_DIFFSERV_BESTEFFORT,
    }
}

pub(crate) fn class_handle(minor: u16) -> TcHandle {
    TcHandle { major: ROOT_HTB_MAJOR, minor }
}

pub(crate) fn cake_leaf_handle(chain_id: u16) -> TcHandle {
    TcHandle { major: LEAF_HANDLE_BASE + chain_id, minor: 0 }
}

// ---- Strongly-typed live kernel TC snapshots ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveRootHtb {
    pub handle: TcHandle,
    pub r2q: u32,
    pub default_minor: u16,
    pub direct_qlen: Option<u32>,
    pub offload: bool,
    pub has_unknown_options: bool,
}

impl LiveRootHtb {
    /// True iff this root HTB qdisc carries Landscape's dedicated magic handle
    /// (`0x4c53:` + `default 0x4cff`) with expected baseline parameters.
    pub(crate) fn is_landscape_owned(&self) -> bool {
        self.handle == ROOT_HTB_HANDLE
            && self.default_minor == ROOT_HTB_DEFAULT_MINOR
            && self.r2q == HTB_DEFAULT_R2Q
            && !self.offload
            && !self.has_unknown_options
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveHtbClass {
    pub handle: TcHandle,
    pub parent: TcHandle,
    pub rate: u64,
    pub ceil: u64,
    pub buffer_ticks: u32,
    pub cbuffer_ticks: u32,
    pub prio: u32,
    pub level: u32,
    pub quantum: Option<u64>,
    pub linklayer: u8,
    pub mpu_rate: u16,
    pub mpu_ceil: u16,
    pub cell_log_rate: u8,
    pub cell_log_ceil: u8,
    pub overhead_rate: u16,
    pub overhead_ceil: u16,
    pub has_unknown_options: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveCakeQdisc {
    pub handle: TcHandle,
    pub parent: TcHandle,
    pub bandwidth: u64,
    pub diffserv: u32,
    pub overhead: i32,
    pub mpu: u32,
    pub flowmode: u32,
    pub nat: bool,
    pub ingress: bool,
    pub split_gso: bool,
    pub rtt: u32,
    pub raw: bool,
    pub atm: u32,
    pub fwmark: u32,
    pub wash: bool,
    pub ack_filter: u32,
    pub autorate: bool,
    pub memlimit: Option<u32>,
    pub has_unknown_options: bool,
}

impl LiveCakeQdisc {
    pub(crate) fn matches_spec(&self, link: &LinkShaperSpec) -> bool {
        let expected_ack = if link.ack_filter { CAKE_ACK_FILTER } else { CAKE_ACK_NONE };
        !self.has_unknown_options
            && self.handle == cake_leaf_handle(link.chain_id)
            && self.parent == class_handle(link.chain_id)
            && self.bandwidth == u64::from(link.egress_kbps) * 125
            && self.diffserv == diffserv_to_u32(link.diffserv)
            && self.overhead == link.overhead
            && self.mpu == u32::from(link.mpu)
            && self.flowmode == CAKE_FLOW_TRIPLE
            && !self.nat
            && !self.ingress
            && self.split_gso
            && self.rtt == 100_000
            && !self.raw
            && self.atm == CAKE_ATM_NONE
            && self.fwmark == 0
            && self.wash == link.wash
            && self.ack_filter == expected_ack
            && !self.autorate
            && self.memlimit.is_none_or(|m| m == 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveFwFilter {
    pub pref: u16,
    pub protocol: u16,
    pub chain: u32,
    pub mark: u32,
    pub mask: u32,
    pub classid: TcHandle,
    pub has_indev: bool,
    pub has_actions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveQdisc {
    RootHtb(LiveRootHtb),
    Cake(LiveCakeQdisc),
    DefaultLeaf { kind: String, handle: TcHandle, parent: TcHandle },
    MqRoot { handle: TcHandle, has_options: bool },
    Other { kind: String, handle: TcHandle, parent: TcHandle },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveClass {
    Htb(LiveHtbClass),
    Mq { handle: TcHandle, parent: TcHandle },
    Other { kind: String, handle: TcHandle, parent: TcHandle },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveFilter {
    Fw(LiveFwFilter),
    /// Kernel `tcf_proto` header emitted before individual `fw` filter nodes.
    FwProtoHeader {
        pref: u16,
        protocol: u16,
        chain: u32,
    },
    Other {
        kind: String,
        pref: u16,
        protocol: u16,
        chain: u32,
        handle: TcHandle,
    },
}

// ---- Encoding TC mutation messages ----

fn nla_u32(kind: u16, val: u32) -> TcOption {
    TcOption::Other(DefaultNla::new(kind, val.to_ne_bytes().to_vec()))
}

fn nla_i32(kind: u16, val: i32) -> TcOption {
    TcOption::Other(DefaultNla::new(kind, val.to_ne_bytes().to_vec()))
}

fn nla_u64(kind: u16, val: u64) -> TcOption {
    TcOption::Other(DefaultNla::new(kind, val.to_ne_bytes().to_vec()))
}

fn encode_htb_glob(default_minor: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(TC_HTB_GLOB_SIZE);
    buf.extend_from_slice(&TC_HTB_PROTOVER.to_ne_bytes());
    buf.extend_from_slice(&HTB_DEFAULT_R2Q.to_ne_bytes());
    buf.extend_from_slice(&u32::from(default_minor).to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // debug
    buf.extend_from_slice(&0u32.to_ne_bytes()); // direct_pkts
    buf
}

fn encode_ratespec(rate32: u32) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0] = 0; // cell_log
    buf[1] = TC_LINKLAYER_ETHERNET;
    buf[2..4].copy_from_slice(&0u16.to_ne_bytes()); // overhead
    buf[4..6].copy_from_slice(&(-1i16).to_ne_bytes()); // cell_align
    buf[6..8].copy_from_slice(&0u16.to_ne_bytes()); // mpu
    buf[8..12].copy_from_slice(&rate32.to_ne_bytes());
    buf
}

fn encode_htb_opt(bytes_per_sec: u64, buffer_ticks: u32, cbuffer_ticks: u32) -> Vec<u8> {
    let rate32 = bytes_per_sec.min(u64::from(u32::MAX)) as u32;
    let spec = encode_ratespec(rate32);
    let mut buf = Vec::with_capacity(TC_HTB_OPT_SIZE);
    buf.extend_from_slice(&spec); // rate
    buf.extend_from_slice(&spec); // ceil
    buf.extend_from_slice(&buffer_ticks.to_ne_bytes());
    buf.extend_from_slice(&cbuffer_ticks.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // quantum (0 = kernel default rate / r2q)
    buf.extend_from_slice(&0u32.to_ne_bytes()); // level (out only)
    buf.extend_from_slice(&0u32.to_ne_bytes()); // prio
    buf
}

/// Build the `RouteNetlinkMessage` to add, change, or delete `obj` on `ifindex`.
pub(crate) fn build_tc_message(ifindex: i32, install: bool, obj: &Object) -> RouteNetlinkMessage {
    let mut msg = TcMessage::with_index(ifindex);
    match obj {
        Object::Root => {
            msg.header.parent = TcHandle::ROOT;
            msg.header.handle = ROOT_HTB_HANDLE;
            if install {
                msg.attributes.push(TcAttribute::Kind("htb".into()));
                msg.attributes.push(TcAttribute::Options(vec![TcOption::Other(DefaultNla::new(
                    TCA_HTB_INIT,
                    encode_htb_glob(ROOT_HTB_DEFAULT_MINOR),
                ))]));
                RouteNetlinkMessage::NewQueueDiscipline(msg)
            } else {
                RouteNetlinkMessage::DelQueueDiscipline(msg)
            }
        }
        Object::Class { id, rate_kbps } => {
            msg.header.parent = ROOT_HTB_HANDLE;
            msg.header.handle = class_handle(*id);
            if install {
                let bytes = u64::from(*rate_kbps) * 125;
                let ticks = tc_calc_xmittime(bytes, 1600);
                let mut opts = vec![TcOption::Other(DefaultNla::new(
                    TCA_HTB_PARMS,
                    encode_htb_opt(bytes, ticks, ticks),
                ))];
                if bytes > u64::from(u32::MAX) {
                    opts.push(nla_u64(TCA_HTB_RATE64, bytes));
                    opts.push(nla_u64(TCA_HTB_CEIL64, bytes));
                }
                msg.attributes.push(TcAttribute::Kind("htb".into()));
                msg.attributes.push(TcAttribute::Options(opts));
                RouteNetlinkMessage::NewTrafficClass(msg)
            } else {
                RouteNetlinkMessage::DelTrafficClass(msg)
            }
        }
        Object::Cake(link) => {
            msg.header.parent = class_handle(link.chain_id);
            msg.header.handle = cake_leaf_handle(link.chain_id);
            if install {
                let bandwidth = u64::from(link.egress_kbps) * 125;
                let ack = if link.ack_filter { CAKE_ACK_FILTER } else { CAKE_ACK_NONE };
                let wash = u32::from(link.wash);
                let opts = vec![
                    nla_u64(TCA_CAKE_BASE_RATE64, bandwidth),
                    nla_u32(TCA_CAKE_DIFFSERV_MODE, diffserv_to_u32(link.diffserv)),
                    nla_i32(TCA_CAKE_OVERHEAD, link.overhead),
                    nla_u32(TCA_CAKE_MPU, u32::from(link.mpu)),
                    nla_u32(TCA_CAKE_ACK_FILTER, ack),
                    nla_u32(TCA_CAKE_WASH, wash),
                ];
                msg.attributes.push(TcAttribute::Kind("cake".into()));
                msg.attributes.push(TcAttribute::Options(opts));
                RouteNetlinkMessage::NewQueueDiscipline(msg)
            } else {
                RouteNetlinkMessage::DelQueueDiscipline(msg)
            }
        }
        Object::Filter(id) => {
            msg.header.parent = ROOT_HTB_HANDLE;
            msg.header.handle = TcHandle::from(u32::from(*id));
            msg.header.info = encode_filter_info(*id, ETH_P_ALL);
            msg.attributes.push(TcAttribute::Kind("fw".into()));
            if install {
                let opts = vec![
                    nla_u32(TCA_FW_CLASSID, u32::from(class_handle(*id))),
                    nla_u32(TCA_FW_MASK, 0xffff_ffff),
                ];
                msg.attributes.push(TcAttribute::Options(opts));
                RouteNetlinkMessage::NewTrafficFilter(msg)
            } else {
                RouteNetlinkMessage::DelTrafficFilter(msg)
            }
        }
    }
}

/// Build a delete message for any raw TC object (used when pruning stale
/// objects under our `0x4c53:` root HTB tree).
pub(crate) fn build_del_qdisc_message(
    ifindex: i32,
    parent: TcHandle,
    handle: TcHandle,
) -> RouteNetlinkMessage {
    let mut msg = TcMessage::with_index(ifindex);
    msg.header.parent = parent;
    msg.header.handle = handle;
    RouteNetlinkMessage::DelQueueDiscipline(msg)
}

pub(crate) fn build_del_class_message(
    ifindex: i32,
    parent: TcHandle,
    handle: TcHandle,
) -> RouteNetlinkMessage {
    let mut msg = TcMessage::with_index(ifindex);
    msg.header.parent = parent;
    msg.header.handle = handle;
    RouteNetlinkMessage::DelTrafficClass(msg)
}

pub(crate) fn build_del_filter_message(
    ifindex: i32,
    parent: TcHandle,
    pref: u16,
    protocol: u16,
    chain: u32,
    kind: &str,
    handle: TcHandle,
) -> RouteNetlinkMessage {
    let mut msg = TcMessage::with_index(ifindex);
    msg.header.parent = parent;
    msg.header.handle = handle;
    msg.header.info = encode_filter_info(pref, protocol);
    if !kind.is_empty() {
        msg.attributes.push(TcAttribute::Kind(kind.to_string()));
    }
    if chain != 0 {
        msg.attributes.push(TcAttribute::Chain(chain));
    }
    RouteNetlinkMessage::DelTrafficFilter(msg)
}

/// Fast predicate used during netns-wide qdisc discovery to find interfaces
/// currently carrying Landscape's magic root HTB (`0x4c53:` + `default 0x4cff`).
pub(crate) fn is_managed_root_htb_message(msg: &TcMessage) -> bool {
    matches!(parse_qdisc_message(msg), LiveQdisc::RootHtb(root) if root.is_landscape_owned())
}

fn tc_kind(msg: &TcMessage) -> Option<&str> {
    msg.attributes.iter().find_map(|a| match a {
        TcAttribute::Kind(k) => Some(k.as_str()),
        _ => None,
    })
}

fn tc_chain(msg: &TcMessage) -> u32 {
    msg.attributes
        .iter()
        .find_map(|a| match a {
            TcAttribute::Chain(c) => Some(*c),
            _ => None,
        })
        .unwrap_or(0)
}

/// Extract raw nested NLA bytes from `TCA_OPTIONS` for non-builtin kinds
/// (`"htb"`, `"cake"`, `"fw"`, `"mq"`).
fn raw_options_bytes(msg: &TcMessage) -> Option<Vec<u8>> {
    for attr in &msg.attributes {
        if let TcAttribute::Options(opts) = attr {
            if opts.is_empty() {
                return Some(Vec::new());
            }
            if let [TcOption::Other(raw)] = opts.as_slice() {
                let mut buf = vec![0u8; raw.value_len()];
                raw.emit_value(&mut buf);
                return Some(buf);
            }
            // Built-in parsed options (e.g., fq_codel); non-empty.
            return Some(vec![1]);
        }
    }
    None
}

fn read_u32(buf: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?))
}

fn read_i32(buf: &[u8]) -> Option<i32> {
    Some(i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?))
}

fn read_u64(buf: &[u8]) -> Option<u64> {
    Some(u64::from_ne_bytes(buf.get(..8)?.try_into().ok()?))
}

fn parse_htb_root(msg: &TcMessage) -> Option<LiveRootHtb> {
    if msg.header.parent != TcHandle::ROOT {
        return None;
    }
    let raw = raw_options_bytes(msg)?;
    let mut r2q = None;
    let mut default_minor = None;
    let mut direct_qlen = None;
    let mut offload = false;
    let mut has_unknown_options = false;

    for nla in NlasIterator::new(&raw) {
        let Ok(nla) = nla else {
            has_unknown_options = true;
            continue;
        };
        match nla.kind() {
            TCA_HTB_INIT if nla.value().len() >= TC_HTB_GLOB_SIZE => {
                let v = nla.value();
                r2q = read_u32(&v[4..8]);
                default_minor = read_u32(&v[8..12]).and_then(|d| u16::try_from(d).ok());
            }
            TCA_HTB_DIRECT_QLEN => {
                direct_qlen = read_u32(nla.value());
            }
            TCA_HTB_OFFLOAD => {
                offload = true;
            }
            TCA_HTB_PAD => {}
            _ => {
                has_unknown_options = true;
            }
        }
    }

    Some(LiveRootHtb {
        handle: msg.header.handle,
        r2q: r2q?,
        default_minor: default_minor?,
        direct_qlen,
        offload,
        has_unknown_options,
    })
}

fn parse_cake_qdisc(msg: &TcMessage) -> Option<LiveCakeQdisc> {
    let raw = raw_options_bytes(msg)?;
    let mut bandwidth = None;
    let mut diffserv = None;
    let mut overhead = None;
    let mut mpu = 0u32;
    let mut flowmode = None;
    let mut nat = false;
    let mut ingress = false;
    let mut split_gso = true;
    let mut rtt = None;
    let mut is_raw = false;
    let mut atm = CAKE_ATM_NONE;
    let mut fwmark = 0u32;
    let mut wash = false;
    let mut ack_filter = None;
    let mut autorate = false;
    let mut memlimit = None;
    let mut has_unknown_options = false;

    for nla in NlasIterator::new(&raw) {
        let Ok(nla) = nla else {
            has_unknown_options = true;
            continue;
        };
        let v = nla.value();
        match nla.kind() {
            // `TCA_CAKE_TARGET` is a read-only derived field (`rtt / 20`) emitted
            // by `sch_cake` `cake_dump` (not user-configurable).
            TCA_CAKE_PAD | TCA_CAKE_TARGET => {}
            TCA_CAKE_BASE_RATE64 => bandwidth = read_u64(v),
            TCA_CAKE_DIFFSERV_MODE => diffserv = read_u32(v),
            TCA_CAKE_ATM => atm = read_u32(v).unwrap_or(u32::MAX),
            TCA_CAKE_FLOW_MODE => flowmode = read_u32(v),
            TCA_CAKE_OVERHEAD => overhead = read_i32(v),
            TCA_CAKE_RTT => rtt = read_u32(v),
            TCA_CAKE_AUTORATE => autorate = read_u32(v).is_none_or(|x| x != 0),
            TCA_CAKE_MEMORY => memlimit = read_u32(v),
            TCA_CAKE_NAT => nat = read_u32(v).is_none_or(|x| x != 0),
            TCA_CAKE_RAW => is_raw = read_u32(v).is_none_or(|x| x != 0),
            TCA_CAKE_WASH => wash = read_u32(v).is_none_or(|x| x != 0),
            TCA_CAKE_MPU => mpu = read_u32(v).unwrap_or(u32::MAX),
            TCA_CAKE_INGRESS => ingress = read_u32(v).is_none_or(|x| x != 0),
            TCA_CAKE_ACK_FILTER => ack_filter = read_u32(v),
            TCA_CAKE_SPLIT_GSO => split_gso = read_u32(v).is_some_and(|x| x != 0),
            TCA_CAKE_FWMARK => fwmark = read_u32(v).unwrap_or(u32::MAX),
            _ => {
                has_unknown_options = true;
            }
        }
    }

    Some(LiveCakeQdisc {
        handle: msg.header.handle,
        parent: msg.header.parent,
        bandwidth: bandwidth?,
        diffserv: diffserv?,
        overhead: overhead?,
        mpu,
        flowmode: flowmode?,
        nat,
        ingress,
        split_gso,
        rtt: rtt?,
        raw: is_raw,
        atm,
        fwmark,
        wash,
        ack_filter: ack_filter?,
        autorate,
        memlimit,
        has_unknown_options,
    })
}

pub(crate) fn parse_qdisc_message(msg: &TcMessage) -> LiveQdisc {
    let kind = tc_kind(msg).unwrap_or("");
    match kind {
        "htb" => {
            if let Some(root) = parse_htb_root(msg) {
                return LiveQdisc::RootHtb(root);
            }
            LiveQdisc::Other {
                kind: kind.to_string(),
                handle: msg.header.handle,
                parent: msg.header.parent,
            }
        }
        "cake" => {
            if let Some(cake) = parse_cake_qdisc(msg) {
                return LiveQdisc::Cake(cake);
            }
            LiveQdisc::Other {
                kind: kind.to_string(),
                handle: msg.header.handle,
                parent: msg.header.parent,
            }
        }
        "mq" if msg.header.parent == TcHandle::ROOT => {
            let has_options = raw_options_bytes(msg).is_some_and(|b| !b.is_empty());
            LiveQdisc::MqRoot { handle: msg.header.handle, has_options }
        }
        "noqueue" | "pfifo_fast" | "fq_codel" | "fq" => LiveQdisc::DefaultLeaf {
            kind: kind.to_string(),
            handle: msg.header.handle,
            parent: msg.header.parent,
        },
        _ => LiveQdisc::Other {
            kind: kind.to_string(),
            handle: msg.header.handle,
            parent: msg.header.parent,
        },
    }
}

pub(crate) fn parse_class_message(msg: &TcMessage) -> LiveClass {
    let kind = tc_kind(msg).unwrap_or("");
    match kind {
        "htb" => {
            if let Some(raw) = raw_options_bytes(msg) {
                let mut parsed_opt: Option<[u8; TC_HTB_OPT_SIZE]> = None;
                let mut rate64: Option<u64> = None;
                let mut ceil64: Option<u64> = None;
                let mut has_unknown_options = false;

                for nla in NlasIterator::new(&raw) {
                    let Ok(nla) = nla else {
                        has_unknown_options = true;
                        continue;
                    };
                    match nla.kind() {
                        TCA_HTB_PARMS if nla.value().len() >= TC_HTB_OPT_SIZE => {
                            let mut arr = [0u8; TC_HTB_OPT_SIZE];
                            arr.copy_from_slice(&nla.value()[..TC_HTB_OPT_SIZE]);
                            parsed_opt = Some(arr);
                        }
                        TCA_HTB_RATE64 => rate64 = read_u64(nla.value()),
                        TCA_HTB_CEIL64 => ceil64 = read_u64(nla.value()),
                        TCA_HTB_RTAB | TCA_HTB_CTAB | TCA_HTB_PAD => {}
                        _ => {
                            has_unknown_options = true;
                        }
                    }
                }

                if let Some(opt) = parsed_opt {
                    let cell_log_rate = opt[0];
                    let linklayer_rate = opt[1] & TC_LINKLAYER_MASK;
                    let overhead_rate = u16::from_ne_bytes([opt[2], opt[3]]);
                    let mpu_rate = u16::from_ne_bytes([opt[6], opt[7]]);
                    let rate32 = u32::from_ne_bytes(opt[8..12].try_into().unwrap());

                    let cell_log_ceil = opt[12];
                    let linklayer_ceil = opt[13] & TC_LINKLAYER_MASK;
                    let overhead_ceil = u16::from_ne_bytes([opt[14], opt[15]]);
                    let mpu_ceil = u16::from_ne_bytes([opt[18], opt[19]]);
                    let ceil32 = u32::from_ne_bytes(opt[20..24].try_into().unwrap());

                    let buffer_ticks = u32::from_ne_bytes(opt[24..28].try_into().unwrap());
                    let cbuffer_ticks = u32::from_ne_bytes(opt[28..32].try_into().unwrap());
                    let quantum_raw = u32::from_ne_bytes(opt[32..36].try_into().unwrap());
                    let level = u32::from_ne_bytes(opt[36..40].try_into().unwrap());
                    let prio = u32::from_ne_bytes(opt[40..44].try_into().unwrap());

                    // If rate and ceil disagree on linklayer, mark as unknown/foreign.
                    if linklayer_rate != linklayer_ceil {
                        has_unknown_options = true;
                    }

                    return LiveClass::Htb(LiveHtbClass {
                        handle: msg.header.handle,
                        parent: msg.header.parent,
                        rate: rate64.unwrap_or_else(|| u64::from(rate32)),
                        ceil: ceil64.unwrap_or_else(|| u64::from(ceil32)),
                        buffer_ticks,
                        cbuffer_ticks,
                        prio,
                        level,
                        quantum: (quantum_raw > 0).then(|| u64::from(quantum_raw)),
                        linklayer: linklayer_rate,
                        mpu_rate,
                        mpu_ceil,
                        cell_log_rate,
                        cell_log_ceil,
                        overhead_rate,
                        overhead_ceil,
                        has_unknown_options,
                    });
                }
            }
            LiveClass::Other {
                kind: kind.to_string(),
                handle: msg.header.handle,
                parent: msg.header.parent,
            }
        }
        "mq" => LiveClass::Mq {
            handle: msg.header.handle,
            parent: msg.header.parent,
        },
        _ => LiveClass::Other {
            kind: kind.to_string(),
            handle: msg.header.handle,
            parent: msg.header.parent,
        },
    }
}

pub(crate) fn parse_filter_message(msg: &TcMessage) -> LiveFilter {
    let kind = tc_kind(msg).unwrap_or("");
    let (pref, protocol) = decode_filter_info(msg.header.info);
    let chain = tc_chain(msg);
    if kind != "fw" {
        return LiveFilter::Other {
            kind: kind.to_string(),
            pref,
            protocol,
            chain,
            handle: msg.header.handle,
        };
    }

    let mark = u32::from(msg.header.handle);
    let Some(raw) = raw_options_bytes(msg) else {
        if mark == 0 {
            return LiveFilter::FwProtoHeader { pref, protocol, chain };
        }
        return LiveFilter::Other {
            kind: kind.to_string(),
            pref,
            protocol,
            chain,
            handle: msg.header.handle,
        };
    };
    if raw.is_empty() && mark == 0 {
        return LiveFilter::FwProtoHeader { pref, protocol, chain };
    }

    let mut classid: Option<TcHandle> = None;
    let mut mask: u32 = 0xffff_ffff;
    let mut has_indev = false;
    let mut has_actions = false;
    let mut invalid = false;

    for nla in NlasIterator::new(&raw) {
        let Ok(nla) = nla else {
            invalid = true;
            continue;
        };
        match nla.kind() {
            TCA_FW_CLASSID => classid = read_u32(nla.value()).map(TcHandle::from),
            TCA_FW_MASK => {
                if let Some(m) = read_u32(nla.value()) {
                    mask = m;
                } else {
                    invalid = true;
                }
            }
            TCA_FW_INDEV => has_indev = true,
            TCA_FW_ACT | TCA_FW_POLICE => has_actions = true,
            _ => invalid = true,
        }
    }

    if invalid {
        return LiveFilter::Other {
            kind: kind.to_string(),
            pref,
            protocol,
            chain,
            handle: msg.header.handle,
        };
    }
    let Some(classid) = classid else {
        return LiveFilter::Other {
            kind: kind.to_string(),
            pref,
            protocol,
            chain,
            handle: msg.header.handle,
        };
    };

    LiveFilter::Fw(LiveFwFilter {
        pref,
        protocol,
        chain,
        mark,
        mask,
        classid,
        has_indev,
        has_actions,
    })
}
