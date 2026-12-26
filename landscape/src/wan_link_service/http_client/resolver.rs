//! One-shot IPv4 lookups for link-local clients. No cache, shared DNS
//! connection, background reader or global DNS policy.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use landscape_common::domain::wan::link::{
    WanLinkState, WanLinkStateHandle, WanSessionState, WanUpstreamDns,
};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::watch;
use tokio::time::Instant;

use super::{SystemResolver, WanHttpError, WanHttpResolver, WanSocketBinding};

const SERVER_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_CNAME_HOPS: usize = 8;

/// Verifies that a link-bound client still matches the live WAN session.
#[derive(Clone)]
pub(super) struct SessionGuard {
    state: watch::Receiver<WanLinkState>,
    epoch: u64,
    v4_lease_generation: u64,
    binding: Arc<WanSocketBinding>,
}

impl SessionGuard {
    pub(super) fn new(
        link: &WanLinkStateHandle,
        session: &WanSessionState,
        binding: Arc<WanSocketBinding>,
    ) -> Self {
        Self {
            state: link.subscribe(),
            epoch: session.epoch,
            v4_lease_generation: session.v4_lease_generation,
            binding,
        }
    }

    pub(super) fn check(&self) -> io::Result<()> {
        let state = self.state.borrow();
        let session = &state.session;
        if self.state.has_changed().is_err()
            || session.epoch != self.epoch
            || session.v4_lease_generation != self.v4_lease_generation
            || session.v4_ip() != Some(self.binding.src)
            || !session.iface().is_some_and(|iface| {
                iface.ifindex == self.binding.ifindex && iface.iface_name == self.binding.iface_name
            })
        {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "WAN session changed"));
        }
        Ok(())
    }

    pub(super) async fn invalidated(&self) {
        let mut rx = self.state.clone();
        loop {
            if self.check().is_err() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Selects one DNS source per lookup, in order of preference: client override,
/// live WAN session, optionally system. A failed lookup never switches sources.
pub struct WanLinkResolver {
    state: watch::Receiver<WanLinkState>,
    epoch: u64,
    v4_lease_generation: u64,
    dns_servers: Vec<Ipv4Addr>,
    allow_system_dns: bool,
    port: u16,
}

impl WanLinkResolver {
    /// Use the same session snapshot as the socket binding.
    pub fn new(link: &WanLinkStateHandle, session: &WanSessionState) -> Self {
        Self {
            state: link.subscribe(),
            epoch: session.epoch,
            v4_lease_generation: session.v4_lease_generation,
            dns_servers: Vec::new(),
            allow_system_dns: true,
            port: 53,
        }
    }

    pub(super) fn without_system_dns(mut self) -> Self {
        self.allow_system_dns = false;
        self
    }

    /// Override DNS for this resolver only. An empty slice restores automatic selection.
    pub fn with_dns_servers(mut self, servers: &[Ipv4Addr]) -> Result<Self, WanHttpError> {
        // Reject invalid overrides before normalization can turn them into an empty list.
        for &ip in servers {
            if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                return Err(WanHttpError::InvalidDnsServer(ip));
            }
        }
        self.dns_servers = WanUpstreamDns::from_ipv4(servers.iter().copied()).ipv4;
        Ok(self)
    }
}

#[async_trait::async_trait]
impl WanHttpResolver for WanLinkResolver {
    async fn resolve(&self, binding: &WanSocketBinding, host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolve_until(binding, host, Instant::now() + super::DEFAULT_CONNECT_TIMEOUT).await
    }

    async fn resolve_until(
        &self,
        binding: &WanSocketBinding,
        host: &str,
        deadline: Instant,
    ) -> io::Result<Vec<IpAddr>> {
        let servers = {
            let state = self.state.borrow();
            let session = &state.session;
            if self.state.has_changed().is_err()
                || session.epoch != self.epoch
                || session.v4_lease_generation != self.v4_lease_generation
                || session.v4_ip() != Some(binding.src)
                || !session.iface().is_some_and(|iface| {
                    iface.ifindex == binding.ifindex && iface.iface_name == binding.iface_name
                })
            {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "WAN session changed"));
            }
            if self.dns_servers.is_empty() {
                session.upstream_dns.ipv4.clone()
            } else {
                self.dns_servers.clone()
            }
        };
        if servers.is_empty() {
            if !self.allow_system_dns {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "no DNS on this WAN"));
            }
            return SystemResolver.resolve(binding, host).await;
        }

        let mut name = Name::from_ascii(host).map_err(io::Error::other)?;
        // Wire names are absolute, even when the URL omits the trailing dot.
        name.set_fqdn(true);
        let mut last_error = io::ErrorKind::TimedOut.into();
        // Reserve one fifth of the shared deadline for TCP/TLS. Redistribute
        // unused time after fast failures, retaining the one-second server cap.
        let now = Instant::now();
        let dns_deadline = deadline - deadline.saturating_duration_since(now) / 5;
        let mut servers = servers.into_iter();
        while let Some(ip) = servers.next() {
            let remaining = dns_deadline.saturating_duration_since(Instant::now());
            let budget = SERVER_TIMEOUT.min(remaining / (servers.len() + 1) as u32);
            if budget.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let server = SocketAddr::new(ip.into(), self.port);
            let lookup = lookup_a(binding, server, name.clone());
            match tokio::time::timeout(budget, lookup).await {
                Ok(Ok(addrs)) => return Ok(addrs),
                Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => return Err(e),
                Ok(Err(e)) => last_error = e,
                Err(_) => last_error = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(last_error)
    }
}

async fn lookup_a(
    binding: &WanSocketBinding,
    server: SocketAddr,
    mut name: Name,
) -> io::Result<Vec<IpAddr>> {
    let mut hops = 0;
    loop {
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.queries.push(Query::query(name.clone(), RecordType::A));
        let response = exchange(binding, server, &request).await?;
        match response.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => {
                return Err(io::Error::new(io::ErrorKind::NotFound, "NXDOMAIN"));
            }
            code => return Err(io::Error::other(format!("DNS server returned {code}"))),
        }

        // Only accept records on the queried name's chain. Recursive servers
        // usually supply the complete chain in the same response.
        let start = hops;
        while let Some(target) = response.answers.iter().find_map(|record| match &record.data {
            RData::CNAME(alias) if record.dns_class == DNSClass::IN && record.name == name => {
                Some(&alias.0)
            }
            _ => None,
        }) {
            if hops == MAX_CNAME_HOPS {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "too many DNS aliases"));
            }
            hops += 1;
            name = target.clone();
        }
        let addresses: Vec<_> = response
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) if record.dns_class == DNSClass::IN && record.name == name => {
                    Some(IpAddr::V4(a.0))
                }
                _ => None,
            })
            .collect();
        if !addresses.is_empty() || hops == start {
            return Ok(addresses);
        }
    }
}

fn decode(bytes: &[u8], request: &Message) -> Option<Message> {
    let reply = Message::from_vec(bytes).ok()?;
    (reply.metadata.id == request.metadata.id
        && reply.metadata.message_type == MessageType::Response
        && reply.metadata.op_code == request.metadata.op_code
        && reply.queries == request.queries)
        .then_some(reply)
}

async fn exchange(
    binding: &WanSocketBinding,
    server: SocketAddr,
    request: &Message,
) -> io::Result<Message> {
    let wire = request.to_vec().map_err(io::Error::other)?;
    {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        binding.bind(&socket)?;
        socket.set_nonblocking(true)?;
        let udp = UdpSocket::from_std(socket.into())?;
        udp.connect(server).await?;
        udp.send(&wire).await?;
        let mut buf = vec![0; 65535];
        loop {
            let size = udp.recv(&mut buf).await?;
            let Some(reply) = decode(&buf[..size], request) else { continue };
            if !reply.metadata.truncation {
                return Ok(reply);
            }
            break;
        }
    }

    let socket = TcpSocket::new_v4()?;
    binding.bind(&SockRef::from(&socket))?;
    let mut tcp = socket.connect(server).await?;
    tcp.write_u16(wire.len() as u16).await?;
    tcp.write_all(&wire).await?;
    let mut buf = vec![0; tcp.read_u16().await? as usize];
    tcp.read_exact(&mut buf).await?;
    decode(&buf, request)
        .filter(|reply| !reply.metadata.truncation)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS TCP response"))
}

#[cfg(test)]
mod tests;
