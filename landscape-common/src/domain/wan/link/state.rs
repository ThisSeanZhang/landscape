//! Per-link carrier + session state shared by the link's sections.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use std::sync::Arc;
use tokio::sync::{RwLock, watch};

use crate::domain::iface::SysIface;
use crate::net::MacAddr;

/// The PPP session supplies the address pair consumed by the IPv4 service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcpResult {
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WanSessionAccess {
    #[default]
    Ethernet,
    Pppd,
    NativePppoe,
}

/// The interface a link's sections operate on: attach iface or ppp device.
#[derive(Debug, Clone, PartialEq)]
pub struct WanSessionIface {
    pub access: WanSessionAccess,
    pub ipcp: Option<IpcpResult>,
    pub ifindex: u32,
    pub iface_name: String,
    pub mac: Option<MacAddr>,
    /// IPv6CP link-local (native PPPoE); stable DHCPv6 source when present.
    pub v6_linklocal: Option<Ipv6Addr>,
    /// Negotiated session L3 MTU (e.g. native PPPoE MRU) when narrower than
    /// the physical carrier MTU; propagated to IPv6 PD routes and MSS clamp.
    pub mtu: Option<u16>,
}

impl WanSessionIface {
    pub fn new(ifindex: u32, iface_name: impl Into<String>, mac: Option<MacAddr>) -> Self {
        Self {
            access: WanSessionAccess::Ethernet,
            ipcp: None,
            ifindex,
            iface_name: iface_name.into(),
            mac,
            v6_linklocal: None,
            mtu: None,
        }
    }

    pub fn with_ppp(mut self, access: WanSessionAccess, local: Ipv4Addr, peer: Ipv4Addr) -> Self {
        self.access = access;
        self.ipcp = Some(IpcpResult { local, peer });
        self
    }

    pub fn ipv6_ready(&self) -> bool {
        self.access != WanSessionAccess::NativePppoe || self.v6_linklocal.is_some()
    }

    pub fn with_v6_linklocal(mut self, addr: Option<Ipv6Addr>) -> Self {
        self.v6_linklocal = addr;
        self
    }

    pub fn with_mtu(mut self, mtu: Option<u16>) -> Self {
        self.mtu = mtu;
        self
    }

    /// Whether the L3 payload is preceded by a 14-byte Ethernet header.
    pub fn has_eth_header(&self) -> bool {
        self.mac.is_some()
    }
}

/// The v4 lease a session holds. NAT re-attaches when it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WanIpv4Lease {
    pub ifindex: u32,
    pub ip: Ipv4Addr,
}

impl WanIpv4Lease {
    pub fn new(ifindex: u32, ip: Ipv4Addr) -> Self {
        Self { ifindex, ip }
    }
}

/// The addresses used for one Ethernet WAN's IPv4 gateway ARP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayArpTarget {
    pub ifindex: u32,
    pub local_mac: MacAddr,
    pub local_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
}

impl GatewayArpTarget {
    pub fn validate(&self) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};

        if self.ifindex == 0 || self.local_mac.is_zero() || self.local_mac.is_multicast() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "expected a WAN interface and unicast MAC",
            ));
        }
        for ip in [self.local_ip, self.gateway_ip] {
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "expected unicast WAN and gateway IPv4 addresses",
                ));
            }
        }
        Ok(())
    }
}

/// The addresses used for one Ethernet WAN's IPv6 gateway NS exchange.
/// The NS source is the interface's own link-local address, looked up at
/// probe time, so only the peer address is carried here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayNsTarget {
    pub ifindex: u32,
    pub local_mac: MacAddr,
    pub gateway_ip: Ipv6Addr,
}

impl GatewayNsTarget {
    pub fn validate(&self) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};

        if self.ifindex == 0 || self.local_mac.is_zero() || self.local_mac.is_multicast() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "expected a WAN interface and unicast MAC",
            ));
        }
        if self.gateway_ip.is_unspecified()
            || self.gateway_ip.is_loopback()
            || self.gateway_ip.is_multicast()
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "expected a unicast gateway IPv6 address",
            ));
        }
        Ok(())
    }
}

/// The delegated v6 prefix bound on the WAN side; nat6 starts on its presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WanIpv6Prefix {
    pub prefix_ip: Ipv6Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum WanSessionPhase {
    #[default]
    Down,
    /// `lease` is `Some` for v4 acquisition; PPP / PD-only anchors are `None`.
    Up { iface: WanSessionIface, lease: Option<WanIpv4Lease> },
}

impl WanSessionPhase {
    pub fn is_up(&self) -> bool {
        matches!(self, WanSessionPhase::Up { .. })
    }

    pub fn iface(&self) -> Option<&WanSessionIface> {
        match self {
            WanSessionPhase::Down => None,
            WanSessionPhase::Up { iface, .. } => Some(iface),
        }
    }
}

/// DNS servers advertised by this WAN, ordered by the peer's preference.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanUpstreamDns {
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub ipv4: Vec<Ipv4Addr>,
}

impl WanUpstreamDns {
    pub fn from_ipv4(servers: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        let mut seen = std::collections::HashSet::new();
        let mut ipv4 = Vec::new();
        for ip in servers {
            if !ip.is_unspecified() && seen.insert(ip) {
                ipv4.push(ip);
            }
        }
        Self { ipv4 }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct WanSessionState {
    pub upstream_dns: WanUpstreamDns,
    pub phase: WanSessionPhase,
    /// Prefix bound by PD. Kept outside `phase` so renewals do not bump `epoch`.
    pub v6_prefix: Option<WanIpv6Prefix>,
    /// WAN-side /128 (prefix + shared IID); `None` when not derivable.
    pub wan_v6_addr: Option<Ipv6Addr>,
    /// Incremented on disconnect or re-anchor, including same-address redials.
    pub epoch: u64,
    /// Identifies uninterrupted IPv4 lease ownership, even if watch updates coalesce.
    pub v4_lease_generation: u64,
}

impl WanSessionState {
    pub fn is_up(&self) -> bool {
        self.phase.is_up()
    }

    pub fn iface(&self) -> Option<&WanSessionIface> {
        self.phase.iface()
    }

    pub fn has_v4_lease(&self) -> bool {
        matches!(self.phase, WanSessionPhase::Up { lease: Some(_), .. })
    }

    pub fn has_v6_prefix(&self) -> bool {
        self.v6_prefix.is_some()
    }

    pub fn wan_v6_addr(&self) -> Option<Ipv6Addr> {
        self.wan_v6_addr
    }

    pub fn v4_ip(&self) -> Option<IpAddr> {
        match &self.phase {
            WanSessionPhase::Up { lease: Some(lease), .. } => Some(IpAddr::V4(lease.ip)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WanLinkState {
    /// Physical attach interface; `None` while it is absent.
    pub carrier: Option<SysIface>,
    /// Each dependent holds a reader through cleanup. Session teardown
    /// drains those readers before releasing encapsulation and addresses.
    pub dependents: Arc<RwLock<()>>,
    pub session: WanSessionState,
}

#[derive(Clone)]
pub struct WanLinkStateHandle {
    tx: watch::Sender<WanLinkState>,
}

impl WanLinkStateHandle {
    pub fn new(carrier: Option<SysIface>) -> (Self, watch::Receiver<WanLinkState>) {
        let (tx, rx) = watch::channel(WanLinkState { carrier, ..Default::default() });
        (Self { tx }, rx)
    }

    pub fn subscribe(&self) -> watch::Receiver<WanLinkState> {
        self.tx.subscribe()
    }

    pub fn snapshot(&self) -> WanLinkState {
        self.tx.borrow().clone()
    }

    /// Notifies only when the carrier identity (name, ifindex) changes.
    pub fn set_carrier(&self, carrier: Option<SysIface>) {
        self.tx.send_if_modified(|state| {
            let changed = match (&state.carrier, &carrier) {
                (None, None) => false,
                (Some(old), Some(new)) => {
                    old.index != new.index || old.iface_name != new.iface_name
                }
                _ => true,
            };
            if changed {
                state.carrier = carrier;
            }
            changed
        });
    }

    /// Publishes a session anchor. Lease-only
    /// changes restart just the `SessionAndLease` sections.
    pub fn session_up(&self, iface: WanSessionIface, lease: Option<WanIpv4Lease>) {
        self.session_up_with_dns(iface, lease, WanUpstreamDns::default());
    }

    pub fn session_up_with_dns(
        &self,
        iface: WanSessionIface,
        lease: Option<WanIpv4Lease>,
        upstream_dns: WanUpstreamDns,
    ) {
        self.tx.send_if_modified(|state| {
            let reanchor = match &state.session.phase {
                WanSessionPhase::Up { iface: old_iface, .. } => {
                    let mut old = old_iface.clone();
                    old.ipcp = iface.ipcp;
                    old != iface
                }
                WanSessionPhase::Down => false,
            };
            let new_phase = WanSessionPhase::Up { iface, lease };
            if state.session.phase == new_phase && state.session.upstream_dns == upstream_dns {
                return false;
            }
            if reanchor
                || !state.session.is_up()
                || state.session.v4_ip() != lease.map(|l| IpAddr::V4(l.ip))
            {
                state.session.v4_lease_generation =
                    state.session.v4_lease_generation.wrapping_add(1);
            }
            state.session.phase = new_phase;
            state.session.upstream_dns = upstream_dns;
            if reanchor {
                state.session.epoch = state.session.epoch.wrapping_add(1);
                // A new anchor invalidates the previous PD lease.
                state.session.v6_prefix = None;
                state.session.wan_v6_addr = None;
            }
            true
        });
    }

    pub fn set_v4_lease(&self, value: Option<WanIpv4Lease>) {
        self.set_v4_lease_with_dns(value, WanUpstreamDns::default());
    }

    /// Publish the address and DHCP DNS together, including DNS-only renewals.
    /// IPCP DNS belongs to the PPP session and survives IPv4 section restarts.
    pub fn set_v4_lease_with_dns(&self, value: Option<WanIpv4Lease>, dns: WanUpstreamDns) {
        self.tx.send_if_modified(|state| {
            let WanSessionPhase::Up { lease, iface } = &mut state.session.phase else {
                return false;
            };
            if value.is_some_and(|lease| lease.ifindex != iface.ifindex) {
                return false;
            }
            let mut changed = *lease != value;
            if changed {
                state.session.v4_lease_generation =
                    state.session.v4_lease_generation.wrapping_add(1);
            }
            *lease = value;
            if iface.ipcp.is_none() && state.session.upstream_dns != dns {
                state.session.upstream_dns = dns;
                changed = true;
            }
            changed
        });
    }

    pub async fn drain_session(&self) {
        self.session_down();
        let gate = self.snapshot().dependents;
        drop(gate.write().await);
    }

    pub fn session_down(&self) {
        self.tx.send_if_modified(|state| {
            if !state.session.phase.is_up() {
                return false;
            }
            state.session.epoch = state.session.epoch.wrapping_add(1);
            state.session.phase = WanSessionPhase::Down;
            state.session.upstream_dns = WanUpstreamDns::default();
            state.session.v6_prefix = None;
            state.session.wan_v6_addr = None;
            true
        });
    }

    /// Publishes the PD prefix and derived /128 without bumping `epoch`.
    /// Unchanged updates are no-ops.
    pub fn set_v6_prefix(&self, prefix: WanIpv6Prefix, wan_addr: Option<Ipv6Addr>) {
        self.tx.send_if_modified(|state| {
            if !state.session.is_up()
                || (state.session.v6_prefix == Some(prefix)
                    && state.session.wan_v6_addr == wan_addr)
            {
                return false;
            }
            state.session.v6_prefix = Some(prefix);
            state.session.wan_v6_addr = wan_addr;
            true
        });
    }

    pub fn clear_v6_prefix(&self) {
        self.tx.send_if_modified(|state| {
            if state.session.v6_prefix.is_none() && state.session.wan_v6_addr.is_none() {
                return false;
            }
            state.session.v6_prefix = None;
            state.session.wan_v6_addr = None;
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface() -> WanSessionIface {
        WanSessionIface::new(3, "eth0", None)
    }

    fn lease(ip: [u8; 4]) -> WanIpv4Lease {
        WanIpv4Lease::new(3, Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]))
    }

    #[test]
    fn dns_only_updates_notify_without_reanchoring() {
        let (link, mut rx) = WanLinkStateHandle::new(None);
        let lease = lease([10, 0, 0, 2]);
        link.session_up(iface(), Some(lease));
        let epoch = rx.borrow_and_update().session.epoch;
        let server = Ipv4Addr::new(10, 0, 0, 53);
        let dns = WanUpstreamDns::from_ipv4([server]);
        link.set_v4_lease_with_dns(Some(WanIpv4Lease::new(77, lease.ip)), dns.clone());
        assert!(!rx.has_changed().unwrap());
        link.set_v4_lease_with_dns(Some(lease), dns.clone());
        assert!(rx.has_changed().unwrap());
        assert_eq!(rx.borrow_and_update().session.epoch, epoch);
        link.set_v4_lease_with_dns(Some(lease), dns);
        assert!(!rx.has_changed().unwrap());
        link.session_up(WanSessionIface::new(7, "other", None), None);
        assert!(rx.borrow().session.upstream_dns.ipv4.is_empty());
    }

    #[test]
    fn v4_generation_tracks_lease_continuity_independently_of_dns_and_epoch() {
        let (link, _) = WanLinkStateHandle::new(None);
        let a = Some(lease([192, 0, 2, 1]));
        let b = Some(lease([192, 0, 2, 2]));
        link.session_up(iface(), a);
        let generation = || link.snapshot().session.v4_lease_generation;
        let first = generation();
        link.session_up_with_dns(iface(), a, WanUpstreamDns::from_ipv4([Ipv4Addr::LOCALHOST]));
        link.set_v4_lease(a);
        assert_eq!(generation(), first);
        link.set_v4_lease(None);
        assert_ne!(generation(), first);
        link.set_v4_lease(a);
        let second = generation();
        assert_ne!(second, first);
        link.session_up(iface(), b);
        assert_ne!(generation(), second);
        assert_eq!(link.snapshot().session.epoch, 0);
    }

    #[test]
    fn epoch_tracks_anchor_identity_not_lease() {
        let (handle, rx) = WanLinkStateHandle::new(None);
        assert_eq!(rx.borrow().session.epoch, 0);
        assert!(!rx.borrow().session.is_up());

        // Down -> Up: no bump; the transition propagates via `!is_up()`.
        handle.session_up(iface(), Some(lease([10, 0, 0, 2])));
        assert_eq!(rx.borrow().session.epoch, 0);
        assert!(rx.borrow().session.has_v4_lease());

        // Same-value dedup is a no-op.
        handle.session_up(iface(), Some(lease([10, 0, 0, 2])));
        assert_eq!(rx.borrow().session.epoch, 0);

        // Lease change on the same anchor: no bump.
        handle.session_up(iface(), Some(lease([10, 0, 0, 3])));
        assert_eq!(rx.borrow().session.epoch, 0);
        assert!(rx.borrow().session.has_v4_lease());

        // The new session can have the exact same addresses.
        handle.session_down();
        handle.session_up(iface(), Some(lease([10, 0, 0, 3])));
        assert_eq!(rx.borrow().session.epoch, 1);

        // Re-anchor (Up -> Up with a different iface): bump.
        let other = WanSessionIface::new(7, "eth1", None);
        handle.session_up(other, Some(WanIpv4Lease::new(7, Ipv4Addr::new(10, 0, 0, 4))));
        assert_eq!(rx.borrow().session.epoch, 2);
    }

    #[test]
    fn up_without_lease_is_not_a_lease() {
        let (handle, rx) = WanLinkStateHandle::new(None);
        handle.session_up(iface(), None);
        let snapshot = rx.borrow().clone();
        assert!(snapshot.session.is_up());
        assert!(!snapshot.session.has_v4_lease());
        assert_eq!(snapshot.session.v4_ip(), None);
        assert!(snapshot.carrier.is_none());
    }

    fn v6_prefix(n: u16) -> WanIpv6Prefix {
        WanIpv6Prefix {
            prefix_ip: Ipv6Addr::new(0x2001, 0xdb8, 0, n, 0, 0, 0, 0),
            prefix_len: 56,
        }
    }

    fn wan_addr(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, n, 0x8000, 0, 0, 0x1234)
    }

    #[test]
    fn v6_prefix_updates_do_not_bump_epoch() {
        let (handle, rx) = WanLinkStateHandle::new(None);
        handle.session_up(iface(), None);
        let epoch = rx.borrow().session.epoch;

        handle.set_v6_prefix(v6_prefix(1), Some(wan_addr(1)));
        assert!(rx.borrow().session.has_v6_prefix());
        assert_eq!(rx.borrow().session.wan_v6_addr(), Some(wan_addr(1)));
        assert_eq!(rx.borrow().session.epoch, epoch);

        // Same-prefix renewal is a no-op (no watch notification).
        handle.set_v6_prefix(v6_prefix(1), Some(wan_addr(1)));
        assert_eq!(rx.borrow().session.epoch, epoch);

        handle.set_v6_prefix(v6_prefix(2), Some(wan_addr(2)));
        assert_eq!(rx.borrow().session.v6_prefix, Some(v6_prefix(2)));
        assert_eq!(rx.borrow().session.wan_v6_addr(), Some(wan_addr(2)));
        assert_eq!(rx.borrow().session.epoch, epoch);

        handle.clear_v6_prefix();
        assert!(!rx.borrow().session.has_v6_prefix());
        assert_eq!(rx.borrow().session.wan_v6_addr(), None);
        handle.clear_v6_prefix();
        assert_eq!(rx.borrow().session.epoch, epoch);
    }

    #[test]
    fn wan_v6_addr_change_alone_notifies() {
        let (handle, rx) = WanLinkStateHandle::new(None);
        handle.session_up(iface(), None);
        handle.set_v6_prefix(v6_prefix(1), Some(wan_addr(1)));

        let changed = rx.clone();
        handle.set_v6_prefix(v6_prefix(1), Some(wan_addr(2)));

        assert!(changed.has_changed().unwrap());
        assert_eq!(rx.borrow().session.wan_v6_addr(), Some(wan_addr(2)));
    }

    #[test]
    fn session_transitions_clear_v6_prefix() {
        let (handle, rx) = WanLinkStateHandle::new(None);
        handle.session_up(iface(), None);
        handle.set_v6_prefix(v6_prefix(1), Some(wan_addr(1)));

        // Lease-only change keeps the prefix bound to this anchor.
        handle.session_up(iface(), Some(lease([10, 0, 0, 2])));
        assert_eq!(rx.borrow().session.v6_prefix, Some(v6_prefix(1)));
        assert_eq!(rx.borrow().session.wan_v6_addr(), Some(wan_addr(1)));

        // Re-anchor (epoch bump) drops the stale lease.
        let other = WanSessionIface::new(7, "eth1", None);
        handle.session_up(other, None);
        assert!(!rx.borrow().session.has_v6_prefix());
        assert_eq!(rx.borrow().session.wan_v6_addr(), None);

        handle.set_v6_prefix(v6_prefix(2), Some(wan_addr(2)));
        handle.session_down();
        assert!(!rx.borrow().session.has_v6_prefix());
        assert_eq!(rx.borrow().session.wan_v6_addr(), None);
    }

    #[tokio::test]
    async fn drain_withdraws_both_families_before_releasing_encapsulation() {
        let (handle, rx) = WanLinkStateHandle::new(None);
        handle.session_up(iface(), Some(lease([10, 0, 0, 2])));
        handle.set_v6_prefix(v6_prefix(1), Some(wan_addr(1)));
        let reader = handle.snapshot().dependents.read_owned().await;
        let drain = handle.drain_session();
        tokio::pin!(drain);
        tokio::select! {
            biased;
            _ = &mut drain => panic!("drained before dependent cleanup"),
            _ = tokio::task::yield_now() => {}
        }
        assert!(!rx.borrow().session.is_up());
        handle.set_v4_lease(Some(lease([10, 0, 0, 3])));
        handle.set_v6_prefix(v6_prefix(2), Some(wan_addr(2)));
        assert!(!rx.borrow().session.has_v4_lease());
        assert!(!rx.borrow().session.has_v6_prefix());
        drop(reader);
        drain.await;
    }
}
