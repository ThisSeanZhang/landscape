use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
};

use crate::{
    domain::iface::get_interface_index_by_name,
    net::MacAddr,
    route::{LanIPv6RouteKey, LanRouteInfo},
};

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeDockerNetwork {
    // Name
    pub name: String,
    pub id: String,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub driver: Option<String>,
    pub containers: HashMap<String, LandscapeDockerNetworkContainer>,
    pub iface_name: String,
    pub options: HashMap<String, String>,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub ip_info: Option<LandscapeDockerIpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub ipv6_info: Option<LandscapeDockerIpInfo>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeDockerNetworkContainer {
    pub name: String,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub mac: Option<MacAddr>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeDockerIpInfo {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub subnet_ip: IpAddr,
    pub prefix: u8,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub gateway: IpAddr,
}

/// Mask `addr` to its IPv6 network prefix of `prefix_len` bits.
pub fn ipv6_subnet_network(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        Ipv6Addr::UNSPECIFIED
    } else if prefix_len >= 128 {
        addr
    } else {
        let mask = !0u128 << (128 - prefix_len);
        Ipv6Addr::from(u128::from(addr) & mask)
    }
}

impl LandscapeDockerNetwork {
    pub fn convert_to_lan_info(&self) -> Option<LanRouteInfo> {
        let Some(ifindex) = get_interface_index_by_name(&self.iface_name) else {
            tracing::debug!("could not read {}'s ifindex", self.iface_name);
            return None;
        };
        self.convert_to_lan_info_with_ifindex(ifindex, None)
    }

    pub fn convert_to_lan_info_with_ifindex(
        &self,
        ifindex: u32,
        mac: Option<MacAddr>,
    ) -> Option<LanRouteInfo> {
        let Some(ip_info) = &self.ip_info else {
            tracing::debug!("{}'s ipv4 ip info is empty", self.iface_name);
            return None;
        };
        if !ip_info.gateway.is_ipv4() || ip_info.prefix == 0 || ip_info.prefix > 32 {
            return None;
        }

        Some(LanRouteInfo::docker_lan_with_mac(
            ifindex,
            &self.iface_name,
            ip_info.gateway,
            ip_info.prefix,
            mac,
        ))
    }

    pub fn convert_to_ipv6_lan_info_with_ifindex(
        &self,
        ifindex: u32,
        mac: Option<MacAddr>,
    ) -> Option<(LanIPv6RouteKey, LanRouteInfo)> {
        let ip_info = self.ipv6_info.as_ref()?;
        let IpAddr::V6(gateway) = ip_info.gateway else {
            return None;
        };
        if ip_info.prefix == 0 || ip_info.prefix > 128 {
            return None;
        }
        let subnet = match ip_info.subnet_ip {
            IpAddr::V6(addr) => ipv6_subnet_network(addr, ip_info.prefix),
            IpAddr::V4(_) => ipv6_subnet_network(gateway, ip_info.prefix),
        };
        let key = LanIPv6RouteKey {
            iface_name: self.iface_name.clone(),
            subnet,
            prefix_len: ip_info.prefix,
        };
        let info = LanRouteInfo::docker_lan_with_mac(
            ifindex,
            &self.iface_name,
            IpAddr::V6(gateway),
            ip_info.prefix,
            mac,
        );
        Some((key, info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn ipv6_subnet_network_masks_host_bits() {
        let addr: Ipv6Addr = "fd00:89:1::1".parse().unwrap();
        assert_eq!(ipv6_subnet_network(addr, 64), "fd00:89:1::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(ipv6_subnet_network(addr, 128), addr);
        assert_eq!(ipv6_subnet_network(addr, 0), Ipv6Addr::UNSPECIFIED);
    }

    #[test]
    fn converts_dual_stack_network_to_lan_infos_with_real_mac() {
        let mac = MacAddr(0x02, 0x42, 0xac, 0x11, 0x00, 0x01);
        let net = LandscapeDockerNetwork {
            name: "podman".to_string(),
            id: "2f259bab93aaaa2542ba43ef33eb990d".to_string(),
            driver: Some("bridge".to_string()),
            containers: HashMap::new(),
            iface_name: "podman0".to_string(),
            options: HashMap::new(),
            ip_info: Some(LandscapeDockerIpInfo {
                subnet_ip: IpAddr::V4(Ipv4Addr::new(10, 89, 0, 0)),
                prefix: 24,
                gateway: IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)),
            }),
            ipv6_info: Some(LandscapeDockerIpInfo {
                subnet_ip: IpAddr::V6("fd00:89::".parse().unwrap()),
                prefix: 64,
                gateway: IpAddr::V6("fd00:89::1".parse().unwrap()),
            }),
        };

        let v4 = net.convert_to_lan_info_with_ifindex(12, Some(mac)).expect("v4 route");
        assert_eq!(v4.ifindex, 12);
        assert_eq!(v4.iface_name, "podman0");
        assert_eq!(v4.iface_ip, IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)));
        assert_eq!(v4.prefix, 24);
        assert_eq!(v4.mac, Some(mac));

        let (v6_key, v6) =
            net.convert_to_ipv6_lan_info_with_ifindex(12, Some(mac)).expect("v6 route");
        assert_eq!(v6_key.iface_name, "podman0");
        assert_eq!(v6_key.subnet, "fd00:89::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6_key.prefix_len, 64);
        assert_eq!(v6.iface_ip, IpAddr::V6("fd00:89::1".parse().unwrap()));
        assert_eq!(v6.mac, Some(mac));
    }
}
