use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::domain::iface::SysIface;
use landscape_common::domain::wan::link::{
    RuntimeWanLinkKind, WanLinkRuntimeConfig, WanLinkStateHandle, WanSessionIface,
    WanSessionStatus, swap_if_changed,
};
use landscape_common::domain::wan::pppd::PPPDConfig;
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use crate::wan_service::pppoe_client::NativeSessions;

/// Own the physical/PPP connection and publish negotiated addresses. Family
/// services can be replaced without terminating this connection.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    iface: SysIface,
    runtime: WanLinkRuntimeConfig,
    service_status: ServiceHandle,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: WanLinkStateHandle,
    session_runtime: Arc<ArcSwap<WanSessionStatus>>,
    native_sessions: NativeSessions,
) {
    let attach_iface_name = runtime.attach_iface_name.clone();
    let link_id = runtime.id;
    let chain_id = runtime.link_chain_id;

    match runtime.kind {
        RuntimeWanLinkKind::Ethernet => {
            swap_if_changed(&session_runtime, WanSessionStatus::Ethernet);
            session
                .session_up(WanSessionIface::new(iface.index, iface.iface_name, iface.mac), None);
            service_status.just_change_status(ServiceStatus::Running);
            service_status.stop_token().cancelled().await;
            session.drain_session().await;
            swap_if_changed(&session_runtime, WanSessionStatus::Stopped);
            service_status.just_change_status(ServiceStatus::Stop);
        }
        RuntimeWanLinkKind::Pppd { ppp_iface_name, peer_id, password, ac, plugin } => {
            swap_if_changed(&session_runtime, WanSessionStatus::Idle);
            let pppd_config = PPPDConfig {
                default_route: false,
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
                session,
                session_runtime,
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
            swap_if_changed(&session_runtime, WanSessionStatus::Idle);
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
                service_status,
                chain_dataplane,
                Some(session),
                session_runtime,
                native_sessions,
            )
            .await;
        }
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
    service_status: ServiceHandle,
    chain_dataplane: Arc<WanLinkDataplane>,
    session: Option<WanLinkStateHandle>,
    session_runtime: Arc<ArcSwap<WanSessionStatus>>,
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
            requested_mru,
            ac_name,
        );
        config.chain_id = chain_id;
        config.lcp_echo_interval = lcp_echo_interval.map(u64::from);
        config.redial_backoff_base_secs = redial_backoff_base_secs;
        crate::wan_service::pppoe_client::run(
            config,
            service_status,
            chain_dataplane,
            session,
            session_runtime,
            native_sessions,
        )
        .await;
    } else {
        swap_if_changed(&session_runtime, WanSessionStatus::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
    }
}
