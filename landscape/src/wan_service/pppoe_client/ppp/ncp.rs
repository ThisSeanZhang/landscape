use std::net::Ipv4Addr;
use std::time::Instant;

use landscape_common::net_proto::ppp::PointToPoint;

use super::super::{PppoeError, PppoeResult};
use super::control::{self, ControlFsm, Decision, Protocol};

const MAX_NCP_RETRIES: u8 = 5;
pub(super) const IDS_PER_ROUND: u8 = (MAX_NCP_RETRIES + 1) * (super::super::MAX_NAK_LOOPS + 1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetworkConfig {
    pub client_ip: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub primary_dns: Option<Ipv4Addr>,
    pub secondary_dns: Option<Ipv4Addr>,
    pub ipv6cp_client_id: Option<[u8; 8]>,
    pub ipv6cp_server_id: Option<[u8; 8]>,
}

struct Ipcp;

const IP_ADDRESS: u8 = 3;
const PRIMARY_DNS: u8 = 129;
const SECONDARY_DNS: u8 = 131;

// RFC 1877 §§1.1, 1.3. Some(0.0.0.0) requests an address. None omits
// a rejected option. Only nonzero values in the final Ack are displayed.
#[derive(Clone, Copy)]
struct IpcpLocal {
    ip: Ipv4Addr,
    primary_dns: Option<Ipv4Addr>,
    secondary_dns: Option<Ipv4Addr>,
}

fn ip_option(kind: u8, ip: Ipv4Addr) -> [u8; 6] {
    let [a, b, c, d] = ip.octets();
    [kind, 6, a, b, c, d]
}

struct Ipv6cp;

// Each NCP negotiates one address option. Reject extras before committing
// any address, keeping the original order of the rejected options.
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

fn ip(opt: &[u8]) -> Option<Ipv4Addr> {
    let [3, 6, a, b, c, d] = *opt else { return None };
    Some(Ipv4Addr::new(a, b, c, d))
}

fn iid(opt: &[u8]) -> Option<[u8; 8]> {
    let [1, 10, ref data @ ..] = *opt else { return None };
    data.try_into().ok()
}

// RFC 5072 §4.1. Use a nonzero local identifier without embedding the MAC.
fn new_iid(other: [u8; 8]) -> [u8; 8] {
    loop {
        let mut id = rand::random::<[u8; 8]>();
        id[0] &= !2;
        if id != [0; 8] && id != other {
            return id;
        }
    }
}

impl Protocol for Ipcp {
    type Local = IpcpLocal;
    type Peer = Ipv4Addr;
    const NUMBER: u16 = 0x8021;
    const RETRIES: u8 = MAX_NCP_RETRIES;
    fn options(local: IpcpLocal) -> Vec<u8> {
        let mut opts = Vec::with_capacity(18);
        opts.extend(ip_option(IP_ADDRESS, local.ip));
        if let Some(dns) = local.primary_dns {
            opts.extend(ip_option(PRIMARY_DNS, dns));
        }
        if let Some(dns) = local.secondary_dns {
            opts.extend(ip_option(SECONDARY_DNS, dns));
        }
        opts
    }
    fn request(
        &self,
        _: IpcpLocal,
        opts: &[&[u8]],
        escalate: bool,
    ) -> PppoeResult<Decision<Ipv4Addr>> {
        // RFC 1332 §3.3. We need a peer address and cannot assign one to the AC.
        if !escalate && matches!(opts, [opt] if opt[0] == 3 && opt.len() != 6) {
            return Ok(Decision::Nak(ip_option(IP_ADDRESS, Ipv4Addr::UNSPECIFIED).to_vec()));
        }
        match address(opts, ip) {
            Decision::Ack(addr) if addr.is_unspecified() => {
                Ok(Decision::Reject(ip_option(IP_ADDRESS, addr).to_vec()))
            }
            Decision::Ignore if !escalate => {
                Ok(Decision::Nak(ip_option(IP_ADDRESS, Ipv4Addr::UNSPECIFIED).to_vec()))
            }
            other => Ok(other),
        }
    }
    fn nak(
        mut local: IpcpLocal,
        _: Option<Ipv4Addr>,
        opts: &[&[u8]],
        _: &[u8],
    ) -> Option<IpcpLocal> {
        // A Nak can suggest IP and DNS together, or only the options that
        // need changing. Validate the entire ordered subset before committing.
        let mut last = 0;
        for &opt in opts {
            let [kind, 6, a, b, c, d] = *opt else { return None };
            if kind <= last {
                return None;
            }
            last = kind;
            let addr = Ipv4Addr::new(a, b, c, d);
            match kind {
                IP_ADDRESS if !addr.is_unspecified() => local.ip = addr,
                PRIMARY_DNS if local.primary_dns.is_some() => {
                    local.primary_dns = (!addr.is_unspecified()).then_some(addr)
                }
                SECONDARY_DNS if local.secondary_dns.is_some() => {
                    local.secondary_dns = (!addr.is_unspecified()).then_some(addr)
                }
                _ => return None,
            }
        }
        Some(local)
    }
    fn reject(mut local: IpcpLocal, opts: &[&[u8]]) -> PppoeResult<IpcpLocal> {
        for opt in opts {
            match opt[0] {
                PRIMARY_DNS => local.primary_dns = None,
                SECONDARY_DNS => local.secondary_dns = None,
                _ => return Err(Self::exhausted()),
            }
        }
        Ok(local)
    }
    fn fallback(local: IpcpLocal) -> Option<IpcpLocal> {
        (local.primary_dns.is_some() || local.secondary_dns.is_some()).then_some(IpcpLocal {
            ip: local.ip,
            primary_dns: None,
            secondary_dns: None,
        })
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
    fn request(
        &self,
        local: [u8; 8],
        opts: &[&[u8]],
        escalate: bool,
    ) -> PppoeResult<Decision<[u8; 8]>> {
        if !escalate && matches!(opts, [opt] if opt[0] == 1 && opt.len() != 10) {
            return Ok(Decision::Nak(Self::options(new_iid(local))));
        }
        match address(opts, iid) {
            Decision::Ack(peer) if peer == [0; 8] || peer == local => {
                if escalate || (peer == [0; 8] && local == peer) {
                    return Ok(Decision::Reject(Self::options(peer)));
                }
                Ok(Decision::Nak(Self::options(new_iid(local))))
            }
            Decision::Ignore => Ok(Decision::Nak(Self::options(new_iid(local)))),
            other => Ok(other),
        }
    }
    fn nak(
        local: [u8; 8],
        peer: Option<[u8; 8]>,
        opts: &[&[u8]],
        last_nak: &[u8],
    ) -> Option<[u8; 8]> {
        let [opt] = opts else { return None };
        let id = iid(opt)?;
        if id == [0; 8] || *opt == last_nak || Some(id) == peer {
            Some(new_iid(peer.unwrap_or(local)))
        } else {
            Some(id)
        }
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

// An exact retry can mean our Ack was lost. A new request in Opened
// invalidates both directions and starts a fresh exchange (RFC 1661 §4.1).
fn exchange<P: Protocol>(
    fsm: &mut ControlFsm<P>,
    parse_peer: fn(&[u8]) -> Option<P::Peer>,
    pkt: &PointToPoint,
    now: Instant,
) -> PppoeResult<Vec<Vec<u8>>>
where
    P::Peer: PartialEq,
{
    let mut out = Vec::new();
    if pkt.is_termination_ack() {
        out.extend(fsm.terminate_ack(now));
        return Ok(out);
    }
    if pkt.is_request()
        && let Some((_, peer)) = fsm.opened()
    {
        if fsm.peer_id() == Some(pkt.id) && parse_peer(&pkt.payload) == Some(peer) {
            return Ok(vec![pkt.gen_ack()]);
        }
        if control::options(&pkt.payload).is_none() {
            return Ok(out);
        }
        out.push(fsm.restart(now));
    }
    out.extend(fsm.input(pkt, now)?);
    Ok(out)
}

pub(super) struct Network {
    v4: ControlFsm<Ipcp>,
    v6: Option<ControlFsm<Ipv6cp>>,
    closed_v6_id: Option<u8>,
}

impl Network {
    pub fn start(mtu: u16, id: u8, now: Instant) -> (Self, Vec<Vec<u8>>) {
        let local = IpcpLocal {
            ip: Ipv4Addr::UNSPECIFIED,
            primary_dns: Some(Ipv4Addr::UNSPECIFIED),
            secondary_dns: Some(Ipv4Addr::UNSPECIFIED),
        };
        let (v4, ip) = ControlFsm::start(Ipcp, local, id, now);
        let mut requests = vec![ip];
        // RFC 5072 §2 and RFC 8200 §5. No link-layer fragmentation is available.
        let v6 = (mtu >= 1280).then(|| {
            let (v6, ipv6) = ControlFsm::start(Ipv6cp, new_iid([0; 8]), id, now);
            requests.push(ipv6);
            v6
        });
        (Self { v4, v6, closed_v6_id: None }, requests)
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.v4.deadline().into_iter().chain(self.v6.as_ref().and_then(ControlFsm::deadline)).min()
    }

    pub fn reject_v6(&mut self) {
        self.v6 = None;
        self.closed_v6_id = None;
    }

    pub fn input(&mut self, pkt: &PointToPoint, now: Instant) -> PppoeResult<Vec<Vec<u8>>> {
        if pkt.is_ipcp() {
            if pkt.is_termination() {
                // IPv4 is required. Acknowledge closure and reopen IPCP within this LCP session.
                return Ok(vec![pkt.get_termination_ack(), self.v4.restart(now)]);
            }
            return exchange(&mut self.v4, ip, pkt, now);
        }
        if pkt.is_ipv6cp() {
            if pkt.is_termination() {
                if let Some(v6) = self.v6.take() {
                    self.closed_v6_id = Some(v6.last_id());
                }
                return Ok(vec![pkt.get_termination_ack()]);
            }
            let mut frames = Vec::new();
            // A peer may reopen a terminated NCP while LCP and IPCP stay open.
            if pkt.is_request()
                && control::options(&pkt.payload).is_some()
                && let Some(id) = self.closed_v6_id.take()
            {
                let (v6, local) =
                    ControlFsm::start(Ipv6cp, new_iid([0; 8]), id.wrapping_add(1), now);
                self.v6 = Some(v6);
                frames.push(local);
            }
            if let Some(v6) = &mut self.v6 {
                // RFC 5072 §4.1 only allows prompting for a missing IID once.
                if pkt.is_request() && pkt.payload.is_empty() && v6.sent_nak() {
                    self.reject_v6();
                    return Ok(vec![pkt.gen_ack()]);
                }
                match exchange(v6, iid, pkt, now) {
                    Err(PppoeError::Ipv6cpRejected) => self.reject_v6(),
                    Ok(replies) => frames.extend(replies),
                    Err(err) => return Err(err),
                }
            }
            return Ok(frames);
        }
        Ok(Vec::new())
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

    pub fn result(&self, already_online: bool) -> Option<NetworkConfig> {
        let (local, server_ip) = self.v4.opened()?;
        // Coalesce initial setup. Once IPv4 is up, an IPv6CP restart must
        // not keep it offline while waiting for the peer (RFC 1661 §3.6).
        let (ipv6cp_client_id, ipv6cp_server_id) =
            match self.v6.as_ref().and_then(ControlFsm::opened) {
                Some((local, peer)) => (Some(local), Some(peer)),
                None if self.v6.is_none() || already_online => (None, None),
                None => return None,
            };
        Some(NetworkConfig {
            client_ip: local.ip,
            server_ip,
            primary_dns: local.primary_dns.filter(|ip| !ip.is_unspecified()),
            secondary_dns: local.secondary_dns.filter(|ip| !ip.is_unspecified()),
            ipv6cp_client_id,
            ipv6cp_server_id,
        })
    }
}
