use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use bollard::{
    Docker,
    models::{EndpointResource, Ipam, NetworkInspect},
    query_parameters::{InspectNetworkOptions, ListNetworksOptions},
};
use landscape_common::{
    domain::iface::{DeviceKind, LandscapeInterface},
    net::MacAddr,
    system::docker::{
        CONTAINER_NETWORK_BRIDGE_OPTION_KEYS,
        network::{
            LandscapeDockerIpInfo, LandscapeDockerNetwork, LandscapeDockerNetworkContainer,
            ipv6_subnet_network,
        },
    },
};

use crate::LandscapeSingleIpInfo;

pub async fn inspect_all_networks(
    docker: &Docker,
) -> Result<Vec<LandscapeDockerNetwork>, bollard::errors::Error> {
    let query: Option<ListNetworksOptions> = None;
    let networks = docker.list_networks(query).await?;

    let mut result = Vec::with_capacity(networks.len());
    let mut cached_host_bridges: Option<Vec<(LandscapeInterface, Vec<LandscapeSingleIpInfo>)>> =
        None;

    for network in networks {
        if let Some(id) = &network.id
            && let Ok(net) = docker.inspect_network(id, None::<InspectNetworkOptions>).await
            && let Some(mut net) = convert_network(net)
        {
            if is_bridge_network_driver(net.driver.as_deref())
                && !crate::docker::bridge::host_iface_exists(&net.iface_name)
                && (net.ip_info.is_some() || net.ipv6_info.is_some())
            {
                let host_bridges = match &cached_host_bridges {
                    Some(bridges) => bridges,
                    None => {
                        let mut scanned = Vec::new();
                        for dev in crate::get_all_devices().await {
                            if matches!(dev.dev_kind, DeviceKind::Bridge) {
                                let addrs = crate::addresses_by_iface_id(dev.index).await;
                                scanned.push((dev, addrs));
                            }
                        }
                        cached_host_bridges.insert(scanned)
                    }
                };
                backfill_bridge_iface_name_from_host(&mut net, host_bridges);
            }
            result.push(net);
        }
    }

    Ok(result)
}

/// Backfill `network.iface_name` from a uniquely matching host Linux bridge
/// when the runtime API omitted the real bridge name (for example Podman compat
/// payloads whose top-level `NetworkInterface` was dropped by `bollard`).
pub fn backfill_bridge_iface_name_from_host(
    network: &mut LandscapeDockerNetwork,
    host_bridges: &[(LandscapeInterface, Vec<LandscapeSingleIpInfo>)],
) -> bool {
    if let Some(matched) = match_host_bridge_by_ipam(network, host_bridges) {
        network.iface_name = matched.name.clone();
        return true;
    }
    false
}

/// Returns `true` when the container network driver represents a host Linux
/// bridge network (Docker `bridge` / Podman netavark `bridge` / omitted driver).
pub fn is_bridge_network_driver(driver: Option<&str>) -> bool {
    match driver.map(str::trim) {
        None | Some("") | Some("bridge") => true,
        Some(_) => false,
    }
}

/// Resolve the host bridge interface name for a container network.
///
/// Order of precedence:
/// 1. Explicit top-level interface field (`network_interface` / `NetworkInterface`,
///    used by Podman / netavark Docker-compat and libpod payloads).
/// 2. Known bridge-name option keys (`com.docker.network.bridge.name`,
///    `network_interface`, `interface_name`, `bridge`).
/// 3. Docker default fallback `br-<first 12 chars of network id>`.
pub fn resolve_bridge_iface_name(
    id: &str,
    options: &HashMap<String, String>,
    network_interface_hint: Option<&str>,
) -> String {
    if let Some(hint) = network_interface_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return hint.to_string();
    }

    for key in CONTAINER_NETWORK_BRIDGE_OPTION_KEYS {
        if let Some(name) = options.get(*key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return name.to_string();
        }
    }

    format!("br-{}", id.get(..12).unwrap_or(id))
}

pub fn convert_network(net: NetworkInspect) -> Option<LandscapeDockerNetwork> {
    convert_network_with_hint(net, None)
}

pub fn convert_network_with_hint(
    net: NetworkInspect,
    network_interface_hint: Option<&str>,
) -> Option<LandscapeDockerNetwork> {
    match (net.name, net.id) {
        (Some(name), Some(id)) => {
            let mut containers = HashMap::new();
            if let Some(old_containers) = net.containers {
                for (key, value) in old_containers.into_iter() {
                    if let Some(container) = convert_container(value) {
                        containers.insert(key, container);
                    }
                }
            }

            let options = net.options.unwrap_or_default();
            let iface_name = resolve_bridge_iface_name(&id, &options, network_interface_hint);
            let (ip_info, ipv6_info) = net.ipam.map(convert_ipam).unwrap_or((None, None));

            Some(LandscapeDockerNetwork {
                name,
                iface_name,
                id,
                containers,
                options,
                driver: net.driver,
                ip_info,
                ipv6_info,
            })
        }
        _ => None,
    }
}

/// Convert a raw Docker / Podman Docker-compat network inspect JSON object into
/// [`LandscapeDockerNetwork`], preserving top-level Podman `NetworkInterface`
/// or `network_interface` fields that `bollard::models::NetworkInspect` drops.
pub fn convert_network_from_json(raw: &serde_json::Value) -> Option<LandscapeDockerNetwork> {
    let network_interface_hint = raw
        .get("NetworkInterface")
        .or_else(|| raw.get("network_interface"))
        .and_then(|v| v.as_str());
    let inspect: NetworkInspect = serde_json::from_value(raw.clone()).ok()?;
    convert_network_with_hint(inspect, network_interface_hint)
}

/// Match a host `Bridge` interface by exact IPAM gateway + prefix when the
/// runtime API omitted the bridge interface name (for example Podman compat
/// responses whose top-level `NetworkInterface` was dropped by the typed client).
pub fn match_host_bridge_by_ipam<'a>(
    network: &LandscapeDockerNetwork,
    bridges: &'a [(LandscapeInterface, Vec<LandscapeSingleIpInfo>)],
) -> Option<&'a LandscapeInterface> {
    if !is_bridge_network_driver(network.driver.as_deref()) {
        return None;
    }

    let mut matched: Option<&LandscapeInterface> = None;
    for (iface, addrs) in bridges {
        if !matches!(iface.dev_kind, DeviceKind::Bridge) {
            continue;
        }
        let v4_matches = network.ip_info.as_ref().is_some_and(|ip| {
            addrs.iter().any(|addr| addr.address == ip.gateway && addr.prefix_len == ip.prefix)
        });
        let v6_matches = network.ipv6_info.as_ref().is_some_and(|ip| {
            addrs.iter().any(|addr| match (addr.address, ip.gateway) {
                (IpAddr::V6(a), IpAddr::V6(gw)) => {
                    addr.prefix_len == ip.prefix
                        && (a == gw
                            || ipv6_subnet_network(a, addr.prefix_len)
                                == ipv6_subnet_network(gw, ip.prefix))
                }
                _ => false,
            })
        });
        if v4_matches || v6_matches {
            if matched.is_some() {
                // Ambiguous match across multiple host bridges: refuse to guess.
                return None;
            }
            matched = Some(iface);
        }
    }

    matched
}

fn convert_container(container: EndpointResource) -> Option<LandscapeDockerNetworkContainer> {
    if let Some(container_name) = container.name {
        let mac = container.mac_address.and_then(|mac_str| MacAddr::from_str(&mac_str));
        Some(LandscapeDockerNetworkContainer { name: container_name, mac })
    } else {
        None
    }
}

fn convert_ipam(ipam: Ipam) -> (Option<LandscapeDockerIpInfo>, Option<LandscapeDockerIpInfo>) {
    let Some(configs) = ipam.config.as_ref() else {
        return (None, None);
    };

    let mut ipv4: Option<LandscapeDockerIpInfo> = None;
    let mut ipv6: Option<LandscapeDockerIpInfo> = None;

    for config in configs {
        let Some(subnet_str) = config.subnet.as_deref() else {
            continue;
        };

        if ipv4.is_none()
            && let Ok(subnet) = cidr::Ipv4Inet::from_str(subnet_str)
        {
            let prefix = subnet.network_length();
            if (1..=32).contains(&prefix) {
                let network_addr = subnet.first_address();
                let gateway = config
                    .gateway
                    .as_deref()
                    .and_then(|gw| gw.parse::<Ipv4Addr>().ok())
                    .unwrap_or_else(|| {
                        if prefix == 32 {
                            subnet.address()
                        } else {
                            Ipv4Addr::from(u32::from(network_addr).saturating_add(1))
                        }
                    });
                ipv4 = Some(LandscapeDockerIpInfo {
                    subnet_ip: IpAddr::V4(network_addr),
                    prefix,
                    gateway: IpAddr::V4(gateway),
                });
            }
            continue;
        }

        if ipv6.is_none()
            && let Ok(subnet) = cidr::Ipv6Inet::from_str(subnet_str)
        {
            let prefix = subnet.network_length();
            if (1..=128).contains(&prefix) {
                let network_addr = subnet.first_address();
                let gateway = config
                    .gateway
                    .as_deref()
                    .and_then(|gw| gw.parse::<Ipv6Addr>().ok())
                    .unwrap_or_else(|| {
                        if prefix == 128 {
                            subnet.address()
                        } else {
                            Ipv6Addr::from(u128::from(network_addr).saturating_add(1))
                        }
                    });
                ipv6 = Some(LandscapeDockerIpInfo {
                    subnet_ip: IpAddr::V6(network_addr),
                    prefix,
                    gateway: IpAddr::V6(gateway),
                });
            }
        }
    }

    (ipv4, ipv6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::domain::iface::{DevState, DeviceType};
    use serde_json::json;

    fn make_bridge_iface(index: u32, name: &str, kind: DeviceKind) -> LandscapeInterface {
        LandscapeInterface {
            name: name.to_string(),
            index,
            mac: Some(MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, index as u8)),
            perm_mac: None,
            dev_type: DeviceType::Ethernet,
            dev_kind: kind,
            dev_status: DevState::Up,
            controller_id: None,
            carrier: true,
            netns_id: None,
            peer_link_id: None,
            is_wireless: false,
        }
    }

    fn single_ip(ifindex: u32, ip: &str, prefix_len: u8) -> LandscapeSingleIpInfo {
        LandscapeSingleIpInfo {
            address: ip.parse().unwrap(),
            is_permanent: true,
            prefix_len,
            ifindex,
        }
    }

    #[test]
    fn podman_compat_json_resolves_top_level_network_interface() {
        let raw_pascal = json!({
            "Name": "podman",
            "Id": "2f259bab93aaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9e",
            "Driver": "bridge",
            "NetworkInterface": "podman0",
            "IPAM": {
                "Driver": "default",
                "Config": [
                    { "Subnet": "10.89.0.0/24", "Gateway": "10.89.0.1" }
                ]
            },
            "Options": {}
        });
        let net = convert_network_from_json(&raw_pascal).expect("parse podman compat json");
        assert_eq!(net.iface_name, "podman0");
        assert_eq!(
            net.ip_info,
            Some(LandscapeDockerIpInfo {
                subnet_ip: IpAddr::V4(Ipv4Addr::new(10, 89, 0, 0)),
                prefix: 24,
                gateway: IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)),
            })
        );
        assert!(net.ipv6_info.is_none());

        let raw_snake = json!({
            "Name": "proxy-net",
            "Id": "abcdef0123456789abcdef0123456789",
            "Driver": "bridge",
            "network_interface": "podman1",
            "IPAM": {
                "Config": [
                    { "Subnet": "10.89.1.0/24", "Gateway": "10.89.1.1" }
                ]
            }
        });
        let net2 = convert_network_from_json(&raw_snake).expect("parse snake_case hint");
        assert_eq!(net2.iface_name, "podman1");
    }

    #[test]
    fn docker_custom_bridge_name_and_option_fallbacks() {
        let mut opts = HashMap::new();
        opts.insert("com.docker.network.bridge.name".to_string(), "docker0".to_string());
        opts.insert("bridge".to_string(), "ignored-lower-priority".to_string());
        assert_eq!(resolve_bridge_iface_name("1234567890abcdef", &opts, None), "docker0");

        let mut podman_opts = HashMap::new();
        podman_opts.insert("com.docker.network.bridge.name".to_string(), "   ".to_string());
        podman_opts.insert("bridge".to_string(), "podman2".to_string());
        assert_eq!(resolve_bridge_iface_name("1234567890abcdef", &podman_opts, None), "podman2");

        let mut netavark_opts = HashMap::new();
        netavark_opts.insert("network_interface".to_string(), "podman3".to_string());
        assert_eq!(resolve_bridge_iface_name("1234567890abcdef", &netavark_opts, None), "podman3");

        // Top-level hint beats options
        assert_eq!(
            resolve_bridge_iface_name("1234567890abcdef", &opts, Some("podman0")),
            "podman0"
        );
    }

    #[test]
    fn default_br_id_prefix_fallback_handles_full_and_short_ids() {
        let empty = HashMap::new();
        assert_eq!(
            resolve_bridge_iface_name("abcdef1234567890ffff", &empty, None),
            "br-abcdef123456"
        );
        assert_eq!(resolve_bridge_iface_name("shortid", &empty, None), "br-shortid");
    }

    #[test]
    fn dual_stack_ipam_parses_ipv4_and_ipv6_in_any_order_and_infers_gateway() {
        let raw_v6_first = json!({
            "Name": "dual-podman",
            "Id": "11223344556677889900aabbccddeeff",
            "Driver": "bridge",
            "NetworkInterface": "podman1",
            "IPAM": {
                "Config": [
                    { "Subnet": "fd00:89:1::/64" },
                    { "Subnet": "10.89.10.0/24" }
                ]
            }
        });
        let net = convert_network_from_json(&raw_v6_first).expect("parse dual stack");
        assert_eq!(net.iface_name, "podman1");
        assert_eq!(
            net.ip_info,
            Some(LandscapeDockerIpInfo {
                subnet_ip: IpAddr::V4(Ipv4Addr::new(10, 89, 10, 0)),
                prefix: 24,
                gateway: IpAddr::V4(Ipv4Addr::new(10, 89, 10, 1)),
            })
        );
        assert_eq!(
            net.ipv6_info,
            Some(LandscapeDockerIpInfo {
                subnet_ip: IpAddr::V6("fd00:89:1::".parse().unwrap()),
                prefix: 64,
                gateway: IpAddr::V6("fd00:89:1::1".parse().unwrap()),
            })
        );
    }

    #[test]
    fn driver_filter_accepts_only_bridge_networks() {
        assert!(is_bridge_network_driver(None));
        assert!(is_bridge_network_driver(Some("")));
        assert!(is_bridge_network_driver(Some("bridge")));
        assert!(!is_bridge_network_driver(Some("host")));
        assert!(!is_bridge_network_driver(Some("none")));
        assert!(!is_bridge_network_driver(Some("null")));
        assert!(!is_bridge_network_driver(Some("macvlan")));
        assert!(!is_bridge_network_driver(Some("ipvlan")));
        assert!(!is_bridge_network_driver(Some("overlay")));
    }

    #[test]
    fn match_host_bridge_by_ipam_finds_unique_bridge_and_rejects_ambiguity() {
        let net = LandscapeDockerNetwork {
            name: "podman".to_string(),
            id: "2f259bab93aaaa2542ba43ef33eb990d".to_string(),
            driver: Some("bridge".to_string()),
            iface_name: "br-2f259bab93aa".to_string(),
            ip_info: Some(LandscapeDockerIpInfo {
                subnet_ip: IpAddr::V4(Ipv4Addr::new(10, 89, 0, 0)),
                prefix: 24,
                gateway: IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)),
            }),
            ..Default::default()
        };

        let bridges = vec![
            (
                make_bridge_iface(5, "br_lan", DeviceKind::Bridge),
                vec![single_ip(5, "192.168.5.1", 24)],
            ),
            (
                make_bridge_iface(12, "podman0", DeviceKind::Bridge),
                vec![single_ip(12, "10.89.0.1", 24)],
            ),
            (
                make_bridge_iface(13, "veth0", DeviceKind::Veth),
                vec![single_ip(13, "10.89.0.1", 24)],
            ),
        ];

        let matched = match_host_bridge_by_ipam(&net, &bridges).expect("match podman0");
        assert_eq!(matched.name, "podman0");
        assert_eq!(matched.index, 12);

        // Two bridges with the same gateway/prefix -> ambiguous -> None
        let ambiguous = vec![
            (
                make_bridge_iface(12, "podman0", DeviceKind::Bridge),
                vec![single_ip(12, "10.89.0.1", 24)],
            ),
            (
                make_bridge_iface(14, "podman1", DeviceKind::Bridge),
                vec![single_ip(14, "10.89.0.1", 24)],
            ),
        ];
        assert!(match_host_bridge_by_ipam(&net, &ambiguous).is_none());

        let mut net_to_backfill = net.clone();
        assert!(backfill_bridge_iface_name_from_host(&mut net_to_backfill, &bridges));
        assert_eq!(net_to_backfill.iface_name, "podman0");

        let mut net_ambiguous = net;
        assert!(!backfill_bridge_iface_name_from_host(&mut net_ambiguous, &ambiguous));
        assert_eq!(net_ambiguous.iface_name, "br-2f259bab93aa");
    }
}
