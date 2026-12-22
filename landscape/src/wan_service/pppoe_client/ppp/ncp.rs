use std::net::Ipv4Addr;
use std::time::Instant;

use landscape_common::net::MacAddr;
use landscape_common::net_proto::ppp::PointToPoint;

use super::super::{PppoeError, PppoeResult};
use super::control::{ControlFsm, Decision, Protocol};

const MAX_NCP_RETRIES: u8 = 5;
// Each timeout after AckRcvd can start a fresh exchange with its own Nak budget.
pub(super) const IDS_PER_ROUND: u8 = (MAX_NCP_RETRIES + 1) * (super::super::MAX_NAK_LOOPS + 1);

#[derive(Debug, Clone, Copy)]
pub(crate) struct NetworkConfig {
    pub client_ip: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub ipv6cp_client_id: Option<[u8; 8]>,
    pub ipv6cp_server_id: Option<[u8; 8]>,
}

struct Ipcp;
struct Ipv6cp;

// Each NCP currently supports a single option. Reject extras without
// committing the peer's address until we can Ack the entire request.
fn address<T>(options: &[&[u8]], parse: fn(&[u8]) -> Option<T>) -> Decision<T> {
    let mut peer = None;
    let mut reject = Vec::new();
    for &opt in options {
        if peer.is_none()
            && let Some(value) = parse(opt)
        {
            peer = Some(value);
        } else {
            reject.extend(opt);
        }
    }
    if reject.is_empty() {
        peer.map_or(Decision::Ignore, Decision::Ack)
    } else {
        Decision::Reject(reject)
    }
}

// IPCP IP-Address carries one endpoint's IPv4 address (RFC 1332 §3.3).
fn ip(opt: &[u8]) -> Option<Ipv4Addr> {
    let [3, 6, a, b, c, d] = *opt else { return None };
    Some(Ipv4Addr::new(a, b, c, d))
}

// IPv6CP negotiates a 64-bit interface identifier (RFC 5072 §4.1).
fn iid(opt: &[u8]) -> Option<[u8; 8]> {
    let [1, 10, ref data @ ..] = *opt else { return None };
    data.try_into().ok()
}

impl Protocol for Ipcp {
    type Local = Ipv4Addr;
    type Peer = Ipv4Addr;
    const NUMBER: u16 = 0x8021;
    const RETRIES: u8 = MAX_NCP_RETRIES;
    fn options(local: Ipv4Addr) -> Vec<u8> {
        PointToPoint::get_ipcp_request_only_client_ip(0, local).payload
    }
    fn request(&self, _: Ipv4Addr, opts: &[&[u8]], _: bool) -> PppoeResult<Decision<Ipv4Addr>> {
        Ok(address(opts, ip))
    }
    fn nak(_: Ipv4Addr, opts: &[&[u8]]) -> Option<Ipv4Addr> {
        let [opt] = opts else { return None };
        ip(opt).filter(|v| !v.is_unspecified())
    }
    fn reject(_: Ipv4Addr, _: &[&[u8]]) -> PppoeResult<Ipv4Addr> {
        Err(Self::exhausted())
    }
    fn timeout() -> PppoeError {
        PppoeError::IpcpTimeout
    }
    fn exhausted() -> PppoeError {
        PppoeError::IpRequiredButRejected
    }
}

impl Protocol for Ipv6cp {
    type Local = [u8; 8];
    type Peer = [u8; 8];
    const NUMBER: u16 = 0x8057;
    const RETRIES: u8 = MAX_NCP_RETRIES;
    fn options(local: [u8; 8]) -> Vec<u8> {
        PointToPoint::get_ipv6cp_request(local.to_vec(), 0).payload
    }
    fn request(&self, _: [u8; 8], opts: &[&[u8]], _: bool) -> PppoeResult<Decision<[u8; 8]>> {
        Ok(address(opts, iid))
    }
    fn nak(_: [u8; 8], opts: &[&[u8]]) -> Option<[u8; 8]> {
        let [opt] = opts else { return None };
        iid(opt)
    }
    fn reject(_: [u8; 8], _: &[&[u8]]) -> PppoeResult<[u8; 8]> {
        Err(Self::exhausted())
    }
    fn timeout() -> PppoeError {
        PppoeError::Ipv6cpRejected
    }
    fn exhausted() -> PppoeError {
        PppoeError::Ipv6cpRejected
    }
}

pub(super) struct Network {
    v4: ControlFsm<Ipcp>,
    v6: Option<ControlFsm<Ipv6cp>>,
}

impl Network {
    pub fn start(mac: MacAddr, id: u8, now: Instant) -> (Self, [Vec<u8>; 2]) {
        let [a, b, c, d, e, f] = mac.octets();
        // Ask the peer to suggest our address in a Configure-Nak (RFC 1332 §3.3).
        let (v4, ip) = ControlFsm::start(Ipcp, Ipv4Addr::UNSPECIFIED, id, now);
        let (v6, ipv6) = ControlFsm::start(Ipv6cp, [a, b, c, 0xff, 0xfe, d, e, f], id, now);
        (Self { v4, v6: Some(v6) }, [ip, ipv6])
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.v4.deadline().into_iter().chain(self.v6.as_ref().and_then(ControlFsm::deadline)).min()
    }

    pub fn reject_v6(&mut self) {
        self.v6 = None;
    }

    pub fn input(&mut self, pkt: &PointToPoint, now: Instant) -> PppoeResult<Option<Vec<u8>>> {
        if pkt.is_ipcp() {
            if pkt.is_termination() {
                return Err(PppoeError::IpRequiredButRejected);
            }
            return self.v4.input(pkt, now);
        }
        if pkt.is_ipv6cp()
            && let Some(v6) = &mut self.v6
        {
            if pkt.is_termination() {
                self.reject_v6();
                return Ok(Some(pkt.get_termination_ack()));
            }
            match v6.input(pkt, now) {
                Err(PppoeError::Ipv6cpRejected) => self.reject_v6(),
                other => return other,
            }
        }
        Ok(None)
    }

    pub fn timeout(&mut self, now: Instant) -> PppoeResult<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        frames.extend(self.v4.timeout(now)?);
        if let Some(v6) = &mut self.v6 {
            match v6.timeout(now) {
                Ok(packet) => frames.extend(packet),
                Err(PppoeError::Ipv6cpRejected) => self.reject_v6(),
                Err(err) => return Err(err),
            }
        }
        Ok(frames)
    }

    pub fn result(&self) -> Option<NetworkConfig> {
        let (client_ip, server_ip) = self.v4.opened()?;
        let (ipv6cp_client_id, ipv6cp_server_id) = match &self.v6 {
            Some(v6) => {
                let (local, peer) = v6.opened()?;
                (Some(local), Some(peer))
            }
            None => (None, None),
        };
        Some(NetworkConfig {
            client_ip,
            server_ip,
            ipv6cp_client_id,
            ipv6cp_server_id,
        })
    }
}
