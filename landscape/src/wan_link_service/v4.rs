use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT;
use landscape_common::cli::web::LAND_HOSTNAME;
use landscape_common::domain::iface::SysIface;
use landscape_common::domain::wan::link::{
    LinkStateHandle, RuntimeWanLinkConfig, RuntimeWanLinkKind, SessionIface, V4Runtime,
    WanLinkV4Model, WanV4Lease, swap_if_changed,
};
use landscape_common::domain::wan::pppd::PPPDConfig;
use landscape_common::route::{LanRouteInfo, LanRouteMode, RouteTargetInfo, WanRouteTarget};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use crate::sys_service::route::IpRouteService;
use crate::wan_service::pppoe_client::NativeSessions;

/// v4 acquisition section. A PPP session is established while the link is
/// active (v4 or PD enabled); the default route is taken only when v4 is
/// enabled. Ethernet without acquisition intent publishes a lease-less anchor
/// only when PD needs one.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    iface: SysIface,
    runtime: RuntimeWanLinkConfig,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<LinkStateHandle>,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
    native_sessions: NativeSessions,
) {
    let attach_iface_name = runtime.attach_iface_name.clone();
    let link_id = runtime.id;
    let chain_id = runtime.link_chain_id;
    let v4_enable = runtime.v4.enable;
    let v4_model = runtime.v4.model.clone();
    let pd_enable = runtime.pd.enable;

    match runtime.kind {
        RuntimeWanLinkKind::Ethernet => {
            if !v4_enable {
                // No v4 acquisition: anchor the net iface for PD if needed.
                run_idle_until_stopped(iface, service_status, session, pd_enable, v4_runtime).await;
                return;
            }
            match v4_model {
                WanLinkV4Model::Nothing | WanLinkV4Model::Ipcp { .. } => {
                    run_idle_until_stopped(iface, service_status, session, pd_enable, v4_runtime)
                        .await;
                }
                WanLinkV4Model::Static {
                    ipv4,
                    ipv4_mask,
                    ipv6: _,
                    default_router,
                    default_router_ip,
                } => {
                    run_static_v4(
                        iface,
                        link_id,
                        chain_id,
                        ipv4,
                        ipv4_mask,
                        default_router,
                        default_router_ip,
                        service_status,
                        route_service,
                        chain_dataplane,
                        session,
                        v4_runtime,
                    )
                    .await;
                }
                WanLinkV4Model::DhcpClient { hostname, default_router, custome_opts: _ } => {
                    run_dhcp_v4(
                        iface,
                        link_id,
                        chain_id,
                        hostname,
                        default_router,
                        service_status,
                        route_service,
                        chain_dataplane,
                        session,
                        v4_runtime,
                    )
                    .await;
                }
            }
        }
        RuntimeWanLinkKind::Pppd { ppp_iface_name, peer_id, password, ac, plugin } => {
            swap_if_changed(&v4_runtime, V4Runtime::Idle);
            let default_router =
                v4_enable && matches!(v4_model, WanLinkV4Model::Ipcp { default_router: true });
            let pppd_config = PPPDConfig {
                default_route: default_router,
                peer_id,
                password,
                ac,
                plugin,
            };
            crate::wan_service::pppd_service::run_pppd_for_link(
                attach_iface_name,
                ppp_iface_name,
                pppd_config,
                service_status,
                route_service,
                chain_dataplane,
                link_id,
                chain_id,
                session,
                v4_runtime,
            )
            .await;
        }
        RuntimeWanLinkKind::PppoeNative {
            username,
            password,
            requested_mru,
            ac_name,
            lcp_echo_interval,
            redial_backoff_base_secs,
        } => {
            swap_if_changed(&v4_runtime, V4Runtime::Idle);
            let default_router =
                v4_enable && matches!(v4_model, WanLinkV4Model::Ipcp { default_router: true });
            run_pppoe_native(
                iface,
                link_id,
                chain_id,
                username,
                password,
                requested_mru,
                ac_name,
                lcp_echo_interval,
                redial_backoff_base_secs,
                default_router,
                service_status,
                route_service,
                chain_dataplane,
                session,
                v4_runtime,
                native_sessions,
            )
            .await;
        }
    }
}

/// Idle run: the net iface is the session anchor. `publish_session` publishes a
/// lease-less anchor (for PD); otherwise the session stays down and no section
/// starts.
async fn run_idle_until_stopped(
    iface: SysIface,
    service_status: ServiceHandle,
    session: Option<LinkStateHandle>,
    publish_session: bool,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
) {
    if publish_session && let Some(session) = session.as_ref() {
        session
            .session_up(SessionIface::new(iface.index, iface.iface_name.clone(), iface.mac), None);
        swap_if_changed(&v4_runtime, V4Runtime::IdleAnchor);
    } else {
        swap_if_changed(&v4_runtime, V4Runtime::Idle);
    }
    service_status.just_change_status(ServiceStatus::Running);
    service_status.stop_token().cancelled().await;
    if publish_session && let Some(session) = session.as_ref() {
        session.session_down();
    }
    swap_if_changed(&v4_runtime, V4Runtime::Stopped);
    service_status.just_change_status(ServiceStatus::Stop);
}

#[allow(clippy::too_many_arguments)]
async fn run_static_v4(
    iface: SysIface,
    link_id: uuid::Uuid,
    chain_id: u16,
    ipv4: Option<Ipv4Addr>,
    ipv4_mask: Option<u8>,
    default_router: bool,
    default_router_ip: Option<Ipv4Addr>,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<LinkStateHandle>,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
) {
    // TODO: IPV6 的设置
    let (Some(ipv4), Some(ipv4_mask)) = (ipv4, ipv4_mask) else {
        tracing::warn!("static v4 model without ipv4/ipv4_mask, running idle");
        run_idle_until_stopped(iface, service_status, session, false, v4_runtime).await;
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
        swap_if_changed(&v4_runtime, V4Runtime::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
        return;
    }

    chain_dataplane.bind_wan_ipv4(iface.index, ipv4, default_router_ip, ipv4_mask, iface.mac);

    let lan_info = LanRouteInfo {
        vid: None,
        ifindex: iface.index,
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
                        iface.index,
                        &iface_name,
                        iface.mac,
                        ipv4,
                        default_router_ip,
                        default_router,
                    ),
                ),
            )
            .await;
    }

    if let Some(session) = session.as_ref() {
        session.session_up(
            SessionIface::new(iface.index, iface_name.clone(), iface.mac),
            Some(WanV4Lease::new(iface.index, ipv4)),
        );
    }

    swap_if_changed(&v4_runtime, V4Runtime::Static { ip: ipv4 });
    service_status.just_change_status(ServiceStatus::Running);
    service_status.stop_token().cancelled().await;

    if let Some(session) = session.as_ref() {
        session.session_down();
    }

    let _ = std::process::Command::new("ip")
        .args(["addr", "del", &format!("{}/{}", ipv4, ipv4_mask), "dev", &iface_name])
        .output();

    route_service.remove_ipv4_link_route(link_id).await;
    route_service.remove_ipv4_wan_reachable(link_id).await;
    chain_dataplane.unbind_wan_ipv4();
    swap_if_changed(&v4_runtime, V4Runtime::Stopped);
    service_status.just_change_status(ServiceStatus::Stop);
}

#[allow(clippy::too_many_arguments)]
async fn run_dhcp_v4(
    iface: SysIface,
    link_id: uuid::Uuid,
    chain_id: u16,
    hostname: Option<String>,
    default_router: bool,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<LinkStateHandle>,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
) {
    if let Some(mac_addr) = iface.mac {
        let hostname = hostname.filter(|h| !h.is_empty()).unwrap_or_else(|| LAND_HOSTNAME.clone());
        let config = crate::wan_service::dhcpv4_client::DhcpV4ClientServiceRuntimeConfig {
            link_id,
            chain_id,
            ifindex: iface.index,
            iface_name: iface.iface_name,
            mac_addr,
            client_port: LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT,
            hostname,
            default_router,
        };
        let services = crate::wan_service::dhcpv4_client::DhcpV4ClientServices {
            route_service,
            chain_dataplane,
            session,
            runtime: v4_runtime,
        };
        crate::wan_service::dhcpv4_client::run(config, services, service_status).await;
    } else {
        swap_if_changed(&v4_runtime, V4Runtime::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_pppoe_native(
    iface: SysIface,
    link_id: uuid::Uuid,
    chain_id: u16,
    username: String,
    password: String,
    requested_mru: u16,
    ac_name: Option<String>,
    lcp_echo_interval: Option<u32>,
    redial_backoff_base_secs: Option<u64>,
    default_router: bool,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<LinkStateHandle>,
    v4_runtime: Arc<ArcSwap<V4Runtime>>,
    native_sessions: NativeSessions,
) {
    if let Some(mac_addr) = iface.mac {
        let mut config = crate::wan_service::pppoe_client::PPPoEClientConfig::new(
            link_id,
            iface.index,
            iface.iface_name,
            mac_addr,
            username,
            password,
            default_router,
            requested_mru,
            ac_name,
        );
        config.chain_id = chain_id;
        config.lcp_echo_interval = lcp_echo_interval.map(u64::from);
        config.redial_backoff_base_secs = redial_backoff_base_secs;
        crate::wan_service::pppoe_client::run(
            config,
            service_status,
            route_service,
            chain_dataplane,
            session,
            v4_runtime,
            native_sessions,
        )
        .await;
    } else {
        swap_if_changed(&v4_runtime, V4Runtime::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
    }
}
