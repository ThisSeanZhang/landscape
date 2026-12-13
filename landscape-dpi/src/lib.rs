//! Landscape DPI (PoC).
//!
//! The eBPF NAT stage copies the first few payload-bearing LAN->WAN packets of
//! each connection into a ringbuf. This crate turns those samples into an L7
//! classification:
//!
//! * [`engine::DpiEngine`] reassembles TCP samples by sequence number and
//!   decides when a flow is finished;
//! * [`tls`], [`http`] and [`signature`] are the stateless protocol parsers.

pub mod engine;
pub mod http;
pub mod signature;
pub mod tls;

use std::fmt;
use std::net::IpAddr;

pub use engine::{DpiEngine, Verdict};

/// Connection identity. `src` is always the LAN (internal) side; together with
/// `create_time` it matches the NAT CT entry (and the connect metric key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_addr: IpAddr,
    pub dst_addr: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_proto: u8,
    pub create_time: u64,
    /// TCP stream within this CT. None for legacy events and datagrams.
    /// Exclude this discriminator when correlating cumulative CT metrics.
    pub generation: Option<u32>,
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proto = match self.l4_proto {
            IPPROTO_TCP => "tcp",
            IPPROTO_UDP => "udp",
            _ => "l4?",
        };
        match (self.src_addr, self.dst_addr) {
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                write!(f, "{proto} [{s}]:{} -> [{d}]:{}", self.src_port, self.dst_port)
            }
            (s, d) => write!(f, "{proto} {s}:{} -> {d}:{}", self.src_port, self.dst_port),
        }
    }
}

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Which side opened the connection. Samples always carry the originator's
/// (client's) payload; `FlowKey::src` stays the LAN side either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Outbound: a LAN host connected out; payload flows src -> dst.
    FromLan,
    /// Inbound (port forward / static mapping); payload flows dst -> src.
    FromWan,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::FromLan => "outbound",
            Direction::FromWan => "inbound",
        })
    }
}

/// One payload sample emitted by the kernel.
#[derive(Debug, Clone)]
pub struct Sample {
    pub key: FlowKey,
    pub dir: Direction,
    /// 0-based sample index within this flow.
    pub pkt_idx: u8,
    /// Raw TCP sequence number of the first payload byte (0 for UDP).
    pub tcp_seq: u32,
    /// Offset of the first payload byte from the start of the originator's
    /// stream (`seq - (isn + 1)`). `None` when the kernel did not see the SYN
    /// (and always for UDP); reassembly then falls back to raw `tcp_seq`.
    pub stream_off: Option<u32>,
    /// Full payload length of the packet (may exceed `data.len()`).
    pub payload_len: u32,
    /// `data` was cut at the kernel snap length.
    pub truncated: bool,
    pub data: Vec<u8>,
}

/// Identified application-layer protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L7Proto {
    Tls,
    Http,
    Quic,
    Ssh,
    BitTorrent,
    Unknown,
}

impl fmt::Display for L7Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            L7Proto::Tls => "tls",
            L7Proto::Http => "http",
            L7Proto::Quic => "quic",
            L7Proto::Ssh => "ssh",
            L7Proto::BitTorrent => "bittorrent",
            L7Proto::Unknown => "unknown",
        })
    }
}

/// Final verdict for one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub proto: L7Proto,
    /// TLS SNI or HTTP Host (lower-cased, port stripped).
    pub server_name: Option<String>,
    /// TLS ALPN protocols offered by the client.
    pub alpn: Vec<String>,
    /// ClientHello advertised TLS 1.3 (`supported_versions` contains 0x0304).
    pub tls13: bool,
    /// ClientHello carries an Encrypted Client Hello extension; `server_name`
    /// is then only the public (outer) name.
    pub ech: bool,
}

impl Classification {
    pub fn proto_only(proto: L7Proto) -> Self {
        Self {
            proto,
            server_name: None,
            alpn: Vec::new(),
            tls13: false,
            ech: false,
        }
    }
}

/// Outcome of running a parser over the bytes collected so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse<T> {
    /// Recognised and fully parsed.
    Done(T),
    /// Looks like this protocol but more bytes are needed.
    NeedMore,
    /// Definitely not this protocol.
    NoMatch,
}
