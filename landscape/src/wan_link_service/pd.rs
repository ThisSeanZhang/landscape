use std::net::Ipv6Addr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use uuid::Uuid;

use landscape_common::LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT;
use landscape_common::domain::wan::link::{
    WanLinkPdRuntimeConfig, WanLinkStateHandle, WanPdPhase, WanSessionIface,
};
use landscape_common::event::hub::IAPrefixEventSender;
use landscape_common::route::RouteTargetInfo;
use landscape_common::service::ServiceHandle;
use landscape_core::pd_prefix::IAPrefixMap;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use crate::sys_service::route::IpRouteService;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    link_id: Uuid,
    chain_id: u16,
    iface: WanSessionIface,
    config: WanLinkPdRuntimeConfig,
    service_status: ServiceHandle,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    prefix_map: IAPrefixMap,
    shared_wan_iid: Arc<u64>,
    prefix_sender: IAPrefixEventSender,
    pd_runtime: Arc<ArcSwap<WanPdPhase>>,
    link_state: WanLinkStateHandle,
) {
    let wan_route_info = wan_route_info(&iface, config.default_router);

    crate::wan_service::ipv6pd_client::v6::dhcp_v6_pd_client(
        link_id,
        chain_id,
        iface.iface_name,
        iface.ifindex,
        iface.access == landscape_common::domain::wan::link::WanSessionAccess::NativePppoe,
        iface.v6_linklocal,
        iface.mac,
        config.mac,
        config.expected_pd_len,
        LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT,
        service_status,
        wan_route_info,
        route_service,
        chain_dataplane,
        prefix_map,
        shared_wan_iid,
        prefix_sender,
        pd_runtime,
        link_state,
    )
    .await;
}

/// Build the PD route target seeded by the PD section. The gateway/iface
/// address stay unspecified until the DHCPv6 lease arrives; the
/// `default_router` flag decides whether the link's route competes for the
/// IPv6 default route once it is published.
fn wan_route_info(iface: &WanSessionIface, default_router: bool) -> RouteTargetInfo {
    RouteTargetInfo::new_gateway_v6(
        iface.ifindex,
        &iface.iface_name,
        iface.mac,
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::UNSPECIFIED,
        default_router,
    )
    .with_mtu(iface.mtu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::net::MacAddr;

    fn iface() -> WanSessionIface {
        WanSessionIface::new(7, "wan0", Some(MacAddr::dummy()))
    }

    #[test]
    fn default_router_flag_is_published() {
        assert!(wan_route_info(&iface(), true).default_route);
        assert!(!wan_route_info(&iface(), false).default_route);
    }

    #[test]
    fn session_mtu_is_propagated() {
        assert_eq!(wan_route_info(&iface(), true).mtu, None);
        assert_eq!(wan_route_info(&iface().with_mtu(Some(1492)), true).mtu, Some(1492));
    }
}
