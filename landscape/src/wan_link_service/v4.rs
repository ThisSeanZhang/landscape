use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT;
use landscape_common::cli::web::LAND_HOSTNAME;
use landscape_common::domain::wan::link::{
    WanIpv4Lease, WanIpv4Status, WanLinkIpv4Model, WanLinkRuntimeConfig, WanLinkStateHandle,
    WanSessionIface, swap_if_changed,
};
use landscape_common::route::{LanRouteInfo, LanRouteMode, RouteTargetInfo, WanRouteTarget};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use crate::sys_service::route::IpRouteService;
use landscape_common::domain::wan::link::WanSessionAccess;

pub(super) async fn run(
    iface: WanSessionIface,
    runtime: WanLinkRuntimeConfig,
    status: ServiceHandle,
    routes: IpRouteService,
    dataplane: Arc<WanLinkDataplane>,
    state: WanLinkStateHandle,
    v4_runtime: Arc<ArcSwap<WanIpv4Status>>,
) {
    let link = runtime.id;
    let chain = runtime.link_chain_id;
    match runtime.v4.model {
        WanLinkIpv4Model::Static {
            ipv4, ipv4_mask, default_router, default_router_ip, ..
        } => {
            run_static_v4(
                iface,
                link,
                chain,
                ipv4,
                ipv4_mask,
                default_router,
                default_router_ip,
                status,
                routes,
                dataplane,
                Some(state),
                v4_runtime,
            )
            .await
        }
        WanLinkIpv4Model::DhcpClient { hostname, default_router, .. } => {
            run_dhcp_v4(
                iface,
                link,
                chain,
                hostname,
                default_router,
                status,
                routes,
                dataplane,
                Some(state),
                v4_runtime,
            )
            .await
        }
        WanLinkIpv4Model::Ipcp { default_router } => {
            let Some(ipcp) = iface.ipcp else {
                status.just_change_status(ServiceStatus::Failed);
                return;
            };
            let index = iface.ifindex;
            let Some((info, reachable)) = ipcp_routes(&iface, default_router) else {
                status.just_change_status(ServiceStatus::Failed);
                return;
            };
            if let Some(mac) = iface.mac {
                dataplane.bind_pppoe_ipv4(index, ipcp.local, ipcp.peer, mac);
            } else {
                dataplane.bind_ppp_ipv4(index, ipcp.local, ipcp.peer, 32);
            }
            routes.insert_ipv4_wan_reachable(link, reachable).await;
            routes.insert_ipv4_link_route(link, WanRouteTarget::link(chain, info)).await;
            state.set_v4_lease(Some(WanIpv4Lease::new(index, ipcp.local)));
            status.just_change_status(ServiceStatus::Running);
            status.stop_token().cancelled().await;
            state.set_v4_lease(None);
            routes.remove_ipv4_link_route(link).await;
            routes.remove_ipv4_wan_reachable(link).await;
            dataplane.unbind_wan_ipv4();
            status.just_change_status(ServiceStatus::Stop);
        }
        WanLinkIpv4Model::Nothing => status.just_change_status(ServiceStatus::Disabled),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_static_v4(
    iface: WanSessionIface,
    link_id: uuid::Uuid,
    chain_id: u16,
    ipv4: Option<Ipv4Addr>,
    ipv4_mask: Option<u8>,
    default_router: bool,
    default_router_ip: Option<Ipv4Addr>,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<WanLinkStateHandle>,
    v4_runtime: Arc<ArcSwap<WanIpv4Status>>,
) {
    let (Some(ipv4), Some(ipv4_mask)) = (ipv4, ipv4_mask) else {
        tracing::warn!("static v4 model without ipv4/ipv4_mask");
        swap_if_changed(&v4_runtime, WanIpv4Status::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
        return;
    };

    let iface_name = iface.iface_name.clone();
    tracing::info!("set ipv4 is: {}", ipv4);
    let addr_cidr = format!("{}/{}", ipv4, ipv4_mask);
    let installed = tokio::process::Command::new("ip")
        .args(["addr", "replace", &addr_cidr, "dev", &iface_name])
        .output()
        .await
        .map(|output| {
            if !output.status.success() {
                tracing::error!(
                    "ip addr replace {} dev {} failed: {:?}",
                    addr_cidr,
                    iface_name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            output.status.success()
        })
        .unwrap_or_else(|e| {
            tracing::error!("spawn ip addr replace failed: {:?}", e);
            false
        });
    if !installed {
        swap_if_changed(&v4_runtime, WanIpv4Status::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
        return;
    }

    chain_dataplane.bind_wan_ipv4(iface.ifindex, ipv4, default_router_ip, ipv4_mask, iface.mac);

    let lan_info = LanRouteInfo {
        vid: None,
        ifindex: iface.ifindex,
        iface_name: iface_name.clone(),
        iface_ip: IpAddr::V4(ipv4),
        mac: iface.mac,
        prefix: ipv4_mask,
        mode: LanRouteMode::WanReachable,
    };
    route_service.insert_ipv4_wan_reachable(link_id, lan_info).await;

    if let Some(default_router_ip) = default_router_ip
        && !default_router_ip.is_broadcast()
        && !default_router_ip.is_unspecified()
        && !default_router_ip.is_loopback()
    {
        if default_router {
            tracing::info!("setting default route: {:?}", default_router_ip);
        }

        route_service
            .insert_ipv4_link_route(
                link_id,
                WanRouteTarget::link(
                    chain_id,
                    RouteTargetInfo::new_gateway_v4(
                        iface.ifindex,
                        &iface_name,
                        iface.mac,
                        ipv4,
                        default_router_ip,
                        default_router,
                    ),
                )
                .with_ipv4_prefix(ipv4_mask),
            )
            .await;
    }

    if let Some(session) = session.as_ref() {
        session.set_v4_lease(Some(WanIpv4Lease::new(iface.ifindex, ipv4)));
    }

    swap_if_changed(&v4_runtime, WanIpv4Status::Static { ip: ipv4 });
    service_status.just_change_status(ServiceStatus::Running);
    service_status.stop_token().cancelled().await;

    if let Some(session) = session.as_ref() {
        session.set_v4_lease(None);
    }

    let _ = std::process::Command::new("ip")
        .args(["addr", "del", &format!("{}/{}", ipv4, ipv4_mask), "dev", &iface_name])
        .output();

    route_service.remove_ipv4_link_route(link_id).await;
    route_service.remove_ipv4_wan_reachable(link_id).await;
    chain_dataplane.unbind_wan_ipv4();
    swap_if_changed(&v4_runtime, WanIpv4Status::Stopped);
    service_status.just_change_status(ServiceStatus::Stop);
}

#[allow(clippy::too_many_arguments)]
async fn run_dhcp_v4(
    iface: WanSessionIface,
    link_id: uuid::Uuid,
    chain_id: u16,
    hostname: Option<String>,
    default_router: bool,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<WanLinkStateHandle>,
    v4_runtime: Arc<ArcSwap<WanIpv4Status>>,
) {
    if let Some(mac_addr) = iface.mac {
        let hostname = hostname.filter(|h| !h.is_empty()).unwrap_or_else(|| LAND_HOSTNAME.clone());
        let config = crate::wan_service::dhcpv4_client::Dhcpv4ClientServiceRuntimeConfig {
            link_id,
            chain_id,
            ifindex: iface.ifindex,
            iface_name: iface.iface_name,
            mac_addr,
            client_port: LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT,
            hostname,
            default_router,
        };
        let services = crate::wan_service::dhcpv4_client::Dhcpv4ClientServices {
            route_service,
            chain_dataplane,
            session,
            runtime: v4_runtime,
        };
        crate::wan_service::dhcpv4_client::run(config, services, service_status).await;
    } else {
        swap_if_changed(&v4_runtime, WanIpv4Status::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
    }
}

fn ipcp_routes(
    iface: &WanSessionIface,
    default_router: bool,
) -> Option<(RouteTargetInfo, LanRouteInfo)> {
    let ipcp = iface.ipcp?;
    let index = iface.ifindex;
    let name = &iface.iface_name;
    let info = match iface.access {
        WanSessionAccess::NativePppoe => RouteTargetInfo::new_gateway_v4(
            index,
            name,
            Some(iface.mac?),
            ipcp.local,
            ipcp.peer,
            default_router,
        )
        .with_mtu(iface.mtu),
        WanSessionAccess::Pppd => {
            RouteTargetInfo::new_p2p_v4(index, name, ipcp.local, ipcp.peer, default_router)
        }
        WanSessionAccess::Ethernet => return None,
    };
    Some((
        info,
        LanRouteInfo {
            vid: None,
            ifindex: index,
            iface_name: name.clone(),
            iface_ip: ipcp.local.into(),
            mac: iface.mac,
            prefix: 32,
            mode: LanRouteMode::WanReachable,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipcp_route_requires_a_negotiated_pair() {
        assert!(ipcp_routes(&WanSessionIface::new(7, "ppp0", None), true).is_none());
    }

    #[test]
    fn ipcp_routes_keep_the_session_next_hop_and_family_preference() {
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        for access in [WanSessionAccess::Pppd, WanSessionAccess::NativePppoe] {
            let mac = (access == WanSessionAccess::NativePppoe)
                .then(landscape_common::net::MacAddr::dummy);
            let iface = WanSessionIface::new(7, "wan", mac).with_ppp(access, local, peer);
            for default in [false, true] {
                let (info, reachable) = ipcp_routes(&iface, default).unwrap();
                assert_eq!(info.ifindex, 7);
                assert_eq!(info.weight, 1);
                assert_eq!(info.default_route, default);
                assert_eq!(info.dev_only_nexthop, access == WanSessionAccess::Pppd);
                assert_eq!(info.iface_ip, IpAddr::V4(local));
                assert_eq!(info.gateway_ip, IpAddr::V4(peer));
                assert_eq!(reachable.prefix, 32);
                assert_eq!(reachable.mode, LanRouteMode::WanReachable);
                assert_eq!(reachable.iface_ip, IpAddr::V4(local));
            }
        }
    }
}
