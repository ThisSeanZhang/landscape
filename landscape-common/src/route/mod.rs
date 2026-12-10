pub mod dataplane;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::net::MacAddr;

/// Identity of a registered WAN route target: a managed WAN link (by
/// permanent uuid) or a docker container network namespace (by name).
#[derive(Eq, Hash, PartialEq, Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum RouteOwner {
    Link(Uuid),
    Netns(String),
}

#[derive(Eq, Hash, PartialEq, Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RouteTargetInfo {
    pub weight: u32,
    pub ifindex: u32,
    pub mac: Option<MacAddr>,
    pub default_route: bool,
    pub is_docker: bool,

    pub iface_name: String,

    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub iface_ip: IpAddr,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub gateway_ip: IpAddr,

    /// Kernel default-route nexthop is interface-only (no `via` gateway),
    /// e.g. point-to-point links whose peer may be unnumbered.
    #[serde(default)]
    pub dev_only_nexthop: bool,

    /// Optional per-route MTU (`RTAX_MTU`), used by native PPPoE links so
    /// host-originated traffic stays within the negotiated MRU while the
    /// underlying physical NIC keeps its native 1500-byte MTU for XDP.
    #[serde(default)]
    pub mtu: Option<u16>,
}

impl RouteTargetInfo {
    pub fn new_gateway_v4(
        ifindex: u32,
        iface_name: &str,
        mac: Option<MacAddr>,
        iface_ip: Ipv4Addr,
        gateway_ip: Ipv4Addr,
        default_route: bool,
    ) -> Self {
        RouteTargetInfo {
            weight: 1,
            ifindex,
            mac,
            default_route,
            is_docker: false,
            iface_name: iface_name.to_string(),
            iface_ip: IpAddr::V4(iface_ip),
            gateway_ip: IpAddr::V4(gateway_ip),
            dev_only_nexthop: false,
            mtu: None,
        }
    }

    pub fn new_gateway_v6(
        ifindex: u32,
        iface_name: &str,
        mac: Option<MacAddr>,
        iface_ip: Ipv6Addr,
        gateway_ip: Ipv6Addr,
        default_route: bool,
    ) -> Self {
        RouteTargetInfo {
            weight: 1,
            ifindex,
            mac,
            default_route,
            is_docker: false,
            iface_name: iface_name.to_string(),
            iface_ip: IpAddr::V6(iface_ip),
            gateway_ip: IpAddr::V6(gateway_ip),
            dev_only_nexthop: false,
            mtu: None,
        }
    }

    /// Point-to-point (pppd): peer as gateway, `dev`-only nexthop, no MAC.
    pub fn new_p2p_v4(
        ifindex: u32,
        iface_name: &str,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        default_route: bool,
    ) -> Self {
        RouteTargetInfo {
            weight: 1,
            ifindex,
            mac: None,
            default_route,
            is_docker: false,
            iface_name: iface_name.to_string(),
            iface_ip: IpAddr::V4(local),
            gateway_ip: IpAddr::V4(peer),
            dev_only_nexthop: true,
            mtu: None,
        }
    }

    /// Attach an optional per-route MTU (`RTAX_MTU`).
    pub fn with_mtu(mut self, mtu: Option<u16>) -> Self {
        self.mtu = mtu;
        self
    }

    /// Test-support only.
    pub fn dummy(ifindex: u32, iface_name: &str, ip: IpAddr) -> Self {
        RouteTargetInfo {
            weight: 0,
            ifindex,
            mac: None,
            default_route: false,
            is_docker: false,
            iface_name: iface_name.to_string(),
            iface_ip: ip,
            gateway_ip: ip,
            dev_only_nexthop: false,
            mtu: None,
        }
    }

    pub fn new_docker(ifindex: u32, iface_name: &str) -> (Self, Self) {
        (
            RouteTargetInfo {
                weight: 0,
                ifindex,
                mac: Some(MacAddr::dummy()),
                default_route: false,
                is_docker: true,
                iface_name: iface_name.to_string(),
                iface_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                gateway_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                dev_only_nexthop: false,
                mtu: None,
            },
            RouteTargetInfo {
                weight: 0,
                ifindex,
                mac: Some(MacAddr::dummy()),
                default_route: false,
                is_docker: true,
                iface_name: iface_name.to_string(),
                iface_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                gateway_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                dev_only_nexthop: false,
                mtu: None,
            },
        )
    }
}

/// A WAN route target paired with the owning link's eBPF chain slot.
///
/// `link_chain_id` is the chain slot of the WAN link that registered the
/// route; the flow-target join passes it into the eBPF WAN slot maps so
/// the dataplane can enter the link's chain without re-resolving its
/// identity. `0` means "no chain": docker/netns targets and links whose
/// dataplane chain is not anchored. Use the [`WanRouteTarget::link`] and
/// [`WanRouteTarget::netns`] constructors: there is no
/// `From<RouteTargetInfo>` so callers cannot silently drop the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanRouteTarget {
    pub info: RouteTargetInfo,
    pub link_chain_id: u16,
}

impl WanRouteTarget {
    pub fn link(link_chain_id: u16, info: RouteTargetInfo) -> Self {
        WanRouteTarget { info, link_chain_id }
    }

    pub fn netns(info: RouteTargetInfo) -> Self {
        WanRouteTarget { info, link_chain_id: 0 }
    }
}

#[derive(Eq, Hash, PartialEq, Debug, Default, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum LanRouteMode {
    #[default]
    Reachable,
    NextHop {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        next_hop_ip: IpAddr,
    },
    WanReachable,
}

#[derive(Eq, Hash, PartialEq, Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanRouteInfo {
    pub ifindex: u32,
    pub iface_name: String,

    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub iface_ip: IpAddr,
    pub mac: Option<MacAddr>,
    pub prefix: u8,
    pub mode: LanRouteMode,
}

impl LanRouteInfo {
    pub fn docker_lan(ifindex: u32, iface_name: &str, gateway: IpAddr, prefix: u8) -> Self {
        Self::docker_lan_with_mac(ifindex, iface_name, gateway, prefix, None)
    }

    pub fn docker_lan_with_mac(
        ifindex: u32,
        iface_name: &str,
        gateway: IpAddr,
        prefix: u8,
        mac: Option<MacAddr>,
    ) -> Self {
        LanRouteInfo {
            ifindex,
            iface_name: iface_name.to_string(),
            iface_ip: gateway,
            mac,
            prefix,
            mode: LanRouteMode::Reachable,
        }
    }

    pub fn is_same_subnet(&self, other: &LanRouteInfo) -> bool {
        if self.prefix != other.prefix {
            return false;
        }

        match (self.iface_ip, other.iface_ip) {
            (IpAddr::V4(ip1), IpAddr::V4(ip2)) => {
                if self.prefix == 0 {
                    return true;
                }
                if self.prefix >= 32 {
                    return ip1 == ip2;
                }
                let mask = !0u32 << (32 - self.prefix);
                (u32::from(ip1) & mask) == (u32::from(ip2) & mask)
            }
            (IpAddr::V6(ip1), IpAddr::V6(ip2)) => {
                if self.prefix == 0 {
                    return true;
                }
                if self.prefix >= 128 {
                    return ip1 == ip2;
                }
                let mask = !0u128 << (128 - self.prefix);
                (u128::from(ip1) & mask) == (u128::from(ip2) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Eq, Hash, PartialEq, Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LanIPv6RouteKey {
    pub iface_name: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub subnet: Ipv6Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanRouteEntry {
    pub owner: RouteOwner,
    pub info: RouteTargetInfo,
    /// Health-check verdict of the owning link; `None` for netns owners
    /// or links without a running health check.
    #[serde(default)]
    pub health: Option<crate::domain::wan::link::WanLinkHealthState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Ipv4LanRouteEntry {
    pub owner: String,
    pub info: LanRouteInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Ipv6LanRouteEntry {
    pub key: LanIPv6RouteKey,
    pub info: LanRouteInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RouteStatusView {
    pub ipv4_wan: Vec<WanRouteEntry>,
    pub ipv6_wan: Vec<WanRouteEntry>,
    pub ipv4_lan: Vec<Ipv4LanRouteEntry>,
    pub ipv6_lan: Vec<Ipv6LanRouteEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn create_v4_route(ip: [u8; 4], prefix: u8) -> LanRouteInfo {
        LanRouteInfo {
            ifindex: 1,
            iface_name: "test".to_string(),
            iface_ip: IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
            mac: None,
            prefix,
            mode: LanRouteMode::Reachable,
        }
    }

    fn create_v6_route(ip: [u16; 8], prefix: u8) -> LanRouteInfo {
        LanRouteInfo {
            ifindex: 1,
            iface_name: "test".to_string(),
            iface_ip: IpAddr::V6(Ipv6Addr::new(
                ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
            )),
            mac: None,
            prefix,
            mode: LanRouteMode::Reachable,
        }
    }

    #[test]
    fn test_same_ipv4_subnet() {
        let route1 = create_v4_route([192, 168, 1, 10], 24);
        let route2 = create_v4_route([192, 168, 1, 20], 24);

        assert!(route1.is_same_subnet(&route2));
        assert!(route2.is_same_subnet(&route1));
    }

    #[test]
    fn test_different_ipv4_subnet() {
        let route1 = create_v4_route([192, 168, 1, 10], 24);
        let route2 = create_v4_route([192, 168, 2, 10], 24);

        assert!(!route1.is_same_subnet(&route2));
        assert!(!route2.is_same_subnet(&route1));
    }

    #[test]
    fn test_ipv4_different_prefix() {
        let route1 = create_v4_route([192, 168, 1, 10], 24);
        let route2 = create_v4_route([192, 168, 1, 10], 16);

        assert!(!route1.is_same_subnet(&route2));
    }

    #[test]
    fn test_ipv4_edge_cases() {
        let route1 = create_v4_route([192, 168, 1, 1], 32);
        let route2 = create_v4_route([192, 168, 1, 1], 32);
        let route3 = create_v4_route([192, 168, 1, 2], 32);

        assert!(route1.is_same_subnet(&route2));
        assert!(!route1.is_same_subnet(&route3));

        let route4 = create_v4_route([192, 168, 1, 1], 0);
        let route5 = create_v4_route([10, 0, 0, 1], 0);
        assert!(route4.is_same_subnet(&route5));
    }

    #[test]
    fn test_same_ipv6_subnet() {
        let route1 = create_v6_route([0x2001, 0xdb8, 0x1234, 0x0001, 0, 0, 0, 0x0001], 64);
        let route2 = create_v6_route([0x2001, 0xdb8, 0x1234, 0x0001, 0, 0, 0, 0x0002], 64);

        assert!(route1.is_same_subnet(&route2));
    }

    #[test]
    fn test_different_ipv6_subnet() {
        let route1 = create_v6_route([0x2001, 0xdb8, 0x1234, 0x0001, 0, 0, 0, 0x0001], 64);
        let route2 = create_v6_route([0x2001, 0xdb8, 0x1234, 0x0002, 0, 0, 0, 0x0001], 64);

        assert!(!route1.is_same_subnet(&route2));
    }

    #[test]
    fn test_mixed_ip_versions() {
        let route_v4 = create_v4_route([192, 168, 1, 1], 24);
        let route_v6 = create_v6_route([0x2001, 0xdb8, 0x1234, 0x0001, 0, 0, 0, 0x0001], 64);

        assert!(!route_v4.is_same_subnet(&route_v6));
        assert!(!route_v6.is_same_subnet(&route_v4));
    }

    #[test]
    fn test_real_world_scenarios() {
        let router1 = create_v4_route([192, 168, 1, 1], 24);
        let computer1 = create_v4_route([192, 168, 1, 100], 24);
        let computer2 = create_v4_route([192, 168, 1, 200], 24);
        let dmz_host = create_v4_route([192, 168, 2, 50], 24);

        assert!(router1.is_same_subnet(&computer1));
        assert!(computer1.is_same_subnet(&computer2));

        assert!(!router1.is_same_subnet(&dmz_host));
        assert!(!computer1.is_same_subnet(&dmz_host));
    }

    #[test]
    fn docker_lan_with_mac_preserves_none_without_forging_zero_mac() {
        let gw = IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1));
        let no_mac = LanRouteInfo::docker_lan(12, "podman0", gw, 24);
        assert_eq!(no_mac.mac, None);

        let explicit_none = LanRouteInfo::docker_lan_with_mac(12, "podman0", gw, 24, None);
        assert_eq!(explicit_none.mac, None);

        let real_mac = MacAddr(0x02, 0x42, 0x0a, 0x59, 0x00, 0x01);
        let with_mac = LanRouteInfo::docker_lan_with_mac(12, "podman0", gw, 24, Some(real_mac));
        assert_eq!(with_mac.mac, Some(real_mac));
    }
}
