use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use super::state::{WanLinkState, WanUpstreamDns};
use crate::domain::wan::link::health::WanLinkHealthStatus;
use crate::service::ServiceStatus;

pub fn swap_if_changed<T: PartialEq>(slot: &ArcSwap<T>, v: T) {
    if **slot.load() != v {
        slot.store(Arc::new(v));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Dhcpv4ClientPhase {
    Discovering {
        attempts: u64,
        backoff_rounds: u32,
    },
    Requesting {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        offered_ip: Ipv4Addr,
    },
    Bound {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        ip: Ipv4Addr,
        prefix: u8,
        lease_secs: u64,
        renew_secs: u64,
    },
    Renewing {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        ip: Ipv4Addr,
    },
    Rebinding {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        ip: Ipv4Addr,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PppoePhase {
    Dialing,
    Negotiating,
    Online {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        local_ip: Ipv4Addr,
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        peer_ip: Ipv4Addr,
        session_id: u16,
        /// Original IPCP slots for v1 clients. New clients use `upstream_dns.ipv4`.
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, nullable = true))]
        primary_dns: Option<Ipv4Addr>,
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, nullable = true))]
        secondary_dns: Option<Ipv4Addr>,
        /// Unix milliseconds when this session was established.
        #[cfg_attr(feature = "openapi", schema(value_type = f64))]
        connected_at: u64,
    },
    RedialBackoff {
        retry_count: u64,
        retry_in_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PppdPhase {
    Spawning,
    WaitingAddr {
        #[cfg_attr(
            feature = "openapi",
            schema(required = true, nullable = true, value_type = Option<String>)
        )]
        local: Option<Ipv4Addr>,
        #[cfg_attr(
            feature = "openapi",
            schema(required = true, nullable = true, value_type = Option<String>)
        )]
        peer: Option<Ipv4Addr>,
    },
    Online {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        local_ip: Ipv4Addr,
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        peer_ip: Ipv4Addr,
        /// Unix milliseconds when this session was established.
        #[cfg_attr(feature = "openapi", schema(value_type = f64))]
        connected_at: u64,
    },
    RestartBackoff {
        failure_count: u32,
        retry_in_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct PdLease {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub prefix_ip: Ipv6Addr,
    pub prefix_len: u8,
    pub valid_secs: u32,
    pub preferred_secs: u32,
    #[cfg_attr(
        feature = "openapi",
        schema(required = true, nullable = true, value_type = Option<String>)
    )]
    pub wan_ip: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WanPdPhase {
    #[default]
    Idle,
    Soliciting,
    Requesting,
    Bound(PdLease),
    Renewing(PdLease),
    Rebinding(PdLease),
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct HealthProbeStatus {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub target: std::net::IpAddr,
    #[cfg_attr(
        feature = "openapi",
        schema(required = true, nullable = true, value_type = Option<u64>)
    )]
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WanHealthCheckStatus {
    #[default]
    Idle,
    Running {
        state: WanLinkHealthStatus,
        #[cfg_attr(
            feature = "openapi",
            schema(required = true, nullable = true, value_type = Option<f64>)
        )]
        rtt_ewma_ms: Option<f64>,
        probes: Vec<HealthProbeStatus>,
    },
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum WanSessionStatus {
    #[default]
    Idle,
    Ethernet,
    Pppoe(PppoePhase),
    Pppd(PppdPhase),
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t")]
#[serde(rename_all = "snake_case")]
pub enum WanIpv4Status {
    #[default]
    Idle,
    Dhcp(Dhcpv4ClientPhase),
    Pppoe(PppoePhase),
    Pppd(PppdPhase),
    Static {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        ip: Ipv4Addr,
    },
    IdleAnchor,
    Stopped,
}

impl From<Dhcpv4ClientPhase> for WanIpv4Status {
    fn from(v: Dhcpv4ClientPhase) -> Self {
        WanIpv4Status::Dhcp(v)
    }
}

#[derive(Debug, Clone)]
pub struct WanLinkSectionsState {
    link_state: watch::Receiver<WanLinkState>,
    session: Arc<ArcSwap<WanSessionStatus>>,
    v4: Arc<ArcSwap<WanIpv4Status>>,
    pd: Arc<ArcSwap<WanPdPhase>>,
    nat4: Arc<ArcSwap<ServiceStatus>>,
    nat6: Arc<ArcSwap<ServiceStatus>>,
    mss: Arc<ArcSwap<ServiceStatus>>,
    firewall: Arc<ArcSwap<ServiceStatus>>,
    portal: Arc<ArcSwap<PortalPhase>>,
    health_check: Arc<ArcSwap<WanHealthCheckStatus>>,
    health_check_v6: Arc<ArcSwap<WanHealthCheckStatus>>,
}

impl WanLinkSectionsState {
    pub fn new(link_state: watch::Receiver<WanLinkState>) -> Self {
        Self {
            link_state,
            session: Default::default(),
            v4: Default::default(),
            pd: Default::default(),
            nat4: Default::default(),
            nat6: Default::default(),
            mss: Default::default(),
            firewall: Default::default(),
            portal: Default::default(),
            health_check: Default::default(),
            health_check_v6: Default::default(),
        }
    }

    pub fn session_slot(&self) -> Arc<ArcSwap<WanSessionStatus>> {
        self.session.clone()
    }

    pub fn v4_slot(&self) -> Arc<ArcSwap<WanIpv4Status>> {
        self.v4.clone()
    }

    pub fn set_v4(&self, v: WanIpv4Status) {
        swap_if_changed(&self.v4, v);
    }

    pub fn v4(&self) -> WanIpv4Status {
        (**self.v4.load()).clone()
    }

    pub fn pd_slot(&self) -> Arc<ArcSwap<WanPdPhase>> {
        self.pd.clone()
    }

    pub fn set_pd(&self, v: WanPdPhase) {
        swap_if_changed(&self.pd, v);
    }

    pub fn pd(&self) -> WanPdPhase {
        (**self.pd.load()).clone()
    }

    pub fn health_check_v6_slot(&self) -> Arc<ArcSwap<WanHealthCheckStatus>> {
        self.health_check_v6.clone()
    }

    pub fn portal_slot(&self) -> Arc<ArcSwap<PortalPhase>> {
        self.portal.clone()
    }

    pub fn health_check_slot(&self) -> Arc<ArcSwap<WanHealthCheckStatus>> {
        self.health_check.clone()
    }

    pub fn set_nat4(&self, v: ServiceStatus) {
        swap_if_changed(&self.nat4, v);
    }

    pub fn nat4_slot(&self) -> Arc<ArcSwap<ServiceStatus>> {
        self.nat4.clone()
    }

    pub fn nat4(&self) -> ServiceStatus {
        (**self.nat4.load()).clone()
    }

    pub fn set_nat6(&self, v: ServiceStatus) {
        swap_if_changed(&self.nat6, v);
    }

    pub fn nat6_slot(&self) -> Arc<ArcSwap<ServiceStatus>> {
        self.nat6.clone()
    }

    pub fn nat6(&self) -> ServiceStatus {
        (**self.nat6.load()).clone()
    }

    pub fn mss_slot(&self) -> Arc<ArcSwap<ServiceStatus>> {
        self.mss.clone()
    }

    pub fn firewall_slot(&self) -> Arc<ArcSwap<ServiceStatus>> {
        self.firewall.clone()
    }

    pub fn set_mss(&self, v: ServiceStatus) {
        swap_if_changed(&self.mss, v);
    }

    pub fn mss(&self) -> ServiceStatus {
        (**self.mss.load()).clone()
    }

    pub fn set_firewall(&self, v: ServiceStatus) {
        swap_if_changed(&self.firewall, v);
    }

    pub fn firewall(&self) -> ServiceStatus {
        (**self.firewall.load()).clone()
    }

    pub fn set_health_check(&self, v: WanHealthCheckStatus) {
        swap_if_changed(&self.health_check, v);
    }

    pub fn health_check(&self) -> WanHealthCheckStatus {
        (**self.health_check.load()).clone()
    }

    pub fn snapshot(&self) -> WanLinkSectionsSnapshot {
        let session = (**self.session.load()).clone();
        WanLinkSectionsSnapshot {
            // Older v1 clients read PPP negotiation details from v4.
            v4: match &session {
                WanSessionStatus::Pppoe(ppp) => WanIpv4Status::Pppoe(ppp.clone()),
                WanSessionStatus::Pppd(ppp) => WanIpv4Status::Pppd(ppp.clone()),
                WanSessionStatus::Stopped => WanIpv4Status::Stopped,
                _ => self.v4(),
            },
            session,
            upstream_dns: self.link_state.borrow().session.upstream_dns.clone(),
            pd: self.pd(),
            nat4: self.nat4(),
            nat6: self.nat6(),
            mss: self.mss(),
            firewall: self.firewall(),
            portal: **self.portal.load(),
            health_check: self.health_check(),
            health_check_v6: (**self.health_check_v6.load()).clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkSectionsSnapshot {
    pub upstream_dns: WanUpstreamDns,
    pub session: WanSessionStatus,
    pub v4: WanIpv4Status,
    pub pd: WanPdPhase,
    pub nat4: ServiceStatus,
    pub nat6: ServiceStatus,
    pub mss: ServiceStatus,
    pub firewall: ServiceStatus,
    pub portal: PortalPhase,
    pub health_check: WanHealthCheckStatus,
    pub health_check_v6: WanHealthCheckStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PortalPhase {
    #[default]
    Idle,
    Probing,
    Authenticating,
    Verifying,
    Online,
    Retry,
    Rejected,
    InvalidConfig,
    Stopped,
}

#[derive(Clone, Default)]
pub struct WanLinkSectionsStore {
    links: Arc<ArcSwap<HashMap<Uuid, Arc<WanLinkSectionsState>>>>,
}

impl WanLinkSectionsStore {
    pub fn install(&self, id: Uuid, sections: Arc<WanLinkSectionsState>) {
        self.links.rcu(|map| {
            let mut new = (**map).clone();
            new.insert(id, sections.clone());
            new
        });
    }

    pub fn remove(&self, id: &Uuid) {
        self.links.rcu(|map| {
            let mut new = (**map).clone();
            new.remove(id);
            new
        });
    }

    pub fn get(&self, id: &Uuid) -> Option<Arc<WanLinkSectionsState>> {
        self.links.load().get(id).cloned()
    }

    pub fn snapshots(&self) -> HashMap<Uuid, WanLinkSectionsSnapshot> {
        self.links.load().iter().map(|(id, s)| (*id, s.snapshot())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_if_changed_keeps_arc_on_equal_value() {
        let slot = ArcSwap::new(Arc::new(WanIpv4Status::Idle));
        let before = slot.load_full();
        swap_if_changed(&slot, WanIpv4Status::Idle);
        let after = slot.load_full();
        assert!(Arc::ptr_eq(&before, &after));

        swap_if_changed(&slot, WanIpv4Status::Stopped);
        assert_eq!(*slot.load_full(), WanIpv4Status::Stopped);
    }

    #[test]
    fn snapshot_reads_ipcp_dns_from_the_current_session() {
        use super::super::state::{
            WanIpv4Lease, WanLinkStateHandle, WanSessionAccess, WanSessionIface,
        };
        let (link, rx) = WanLinkStateHandle::new(None);
        let sections = WanLinkSectionsState::new(rx);
        let local = Ipv4Addr::new(192, 0, 2, 10);
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let iface = WanSessionIface::new(3, "test0", None).with_ppp(
            WanSessionAccess::NativePppoe,
            local,
            peer,
        );
        let dns = WanUpstreamDns::from_ipv4([peer]);
        link.session_up_with_dns(iface.clone(), None, dns.clone());
        link.set_v4_lease(Some(WanIpv4Lease::new(3, local)));
        assert_eq!(sections.snapshot().upstream_dns, dns);
        link.set_v4_lease(None);
        assert_eq!(sections.snapshot().upstream_dns, dns);
        link.session_down();
        assert!(sections.snapshot().upstream_dns.ipv4.is_empty());
        link.session_up(iface, None);
        assert!(sections.snapshot().upstream_dns.ipv4.is_empty());
    }

    #[test]
    fn pppoe_snapshot_keeps_v1_dns_slots_even_when_only_secondary_was_negotiated() {
        use super::super::state::{WanLinkStateHandle, WanSessionAccess, WanSessionIface};
        let (link, rx) = WanLinkStateHandle::new(None);
        let sections = WanLinkSectionsState::new(rx);
        let local_ip = Ipv4Addr::new(192, 0, 2, 10);
        let peer_ip = Ipv4Addr::new(192, 0, 2, 1);
        let dns = Ipv4Addr::new(192, 0, 2, 54);
        link.session_up_with_dns(
            WanSessionIface::new(3, "test0", None).with_ppp(
                WanSessionAccess::NativePppoe,
                local_ip,
                peer_ip,
            ),
            None,
            WanUpstreamDns::from_ipv4([dns]),
        );
        sections.session_slot().store(Arc::new(WanSessionStatus::Pppoe(PppoePhase::Online {
            local_ip,
            peer_ip,
            session_id: 7,
            primary_dns: None,
            secondary_dns: Some(dns),
            connected_at: 0,
        })));
        let json = serde_json::to_value(sections.snapshot()).unwrap();
        for field in ["session", "v4"] {
            let online = &json[field]["online"];
            assert_eq!(online.get("primary_dns"), Some(&serde_json::Value::Null));
            assert_eq!(online["secondary_dns"], "192.0.2.54");
        }
        assert_eq!(json["upstream_dns"]["ipv4"], serde_json::json!(["192.0.2.54"]));
    }

    #[test]
    fn v4_slot_shares_the_cell() {
        let sections = WanLinkSectionsState::new(watch::channel(WanLinkState::default()).1);
        let slot = sections.v4_slot();

        slot.store(Arc::new(WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Requesting {
            offered_ip: Ipv4Addr::new(10, 0, 0, 2),
        })));

        assert_eq!(
            sections.v4(),
            WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Requesting {
                offered_ip: Ipv4Addr::new(10, 0, 0, 2)
            })
        );

        sections.set_v4(WanIpv4Status::Stopped);
        assert_eq!(*slot.load_full(), WanIpv4Status::Stopped);
    }

    #[test]
    fn store_install_remove_snapshot() {
        let store = WanLinkSectionsStore::default();
        let id = Uuid::new_v4();
        let sections =
            Arc::new(WanLinkSectionsState::new(watch::channel(WanLinkState::default()).1));
        sections.set_v4(WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Bound {
            ip: Ipv4Addr::new(1, 2, 3, 4),
            prefix: 24,
            lease_secs: 3600,
            renew_secs: 1800,
        }));

        store.install(id, sections);
        assert_eq!(
            store.snapshots().get(&id).map(|s| s.v4.clone()),
            Some(WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Bound {
                ip: Ipv4Addr::new(1, 2, 3, 4),
                prefix: 24,
                lease_secs: 3600,
                renew_secs: 1800,
            }))
        );

        store.remove(&id);
        assert!(store.get(&id).is_none());
        assert!(store.snapshots().is_empty());
    }
}
