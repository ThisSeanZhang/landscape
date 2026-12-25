use axum::extract::{Path, State};
use landscape::{get_existing_linklocal, get_iface_by_name, set_iface_ip_no_limit};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::iface::api::IfacesInfo;
use landscape_common::{
    domain::iface::api::{AddController, ChangeZone},
    domain::iface::{IfaceZoneType, WifiMode},
};
use landscape_common::{
    domain::iface::api::{ManageIface, VlanCreate},
    domain::iface::{IfaceCpuSoftBalance, NetworkIfaceConfig},
};
use std::net::IpAddr;
use tracing::error;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_iface_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_ifaces))
        .routes(routes!(get_wan_ifaces))
        .routes(routes!(get_wan_candidates))
        .routes(routes!(manage_ifaces, unmanage_iface))
        .routes(routes!(create_dev))
        .routes(routes!(delete_iface))
        .routes(routes!(delete_bridge))
        .routes(routes!(create_vlan))
        .routes(routes!(delete_vlan))
        .routes(routes!(set_controller))
        .routes(routes!(change_zone))
        .routes(routes!(change_dev_status))
        .routes(routes!(change_dev_boot_status))
        .routes(routes!(change_wifi_mode))
        .routes(routes!(get_cpu_balance, set_cpu_balance))
}

#[utoipa::path(
    get,
    path = "/all",
    tag = "Interfaces",
    summary = "List managed and unmanaged interfaces",
    operation_id = "get_ifaces",
    responses((status = 200, description = "Success", body = CommonApiResp<IfacesInfo>))
)]
async fn get_ifaces(State(state): State<LandscapeApp>) -> LandscapeApiResult<IfacesInfo> {
    let result = state.managed.iface_config_service.read_ifaces().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/wan_configs",
    tag = "Interfaces",
    summary = "List WAN interface configurations",
    operation_id = "get_wan_ifaces",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<NetworkIfaceConfig>>))
)]
async fn get_wan_ifaces(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<NetworkIfaceConfig>> {
    let result = state.managed.iface_config_service.get_all_wan_iface_config().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/wan_candidates",
    tag = "Interfaces",
    summary = "List candidate WAN interface names",
    operation_id = "get_wan_candidates",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<String>>))
)]
async fn get_wan_candidates(State(state): State<LandscapeApp>) -> LandscapeApiResult<Vec<String>> {
    let mut names: Vec<String> = state
        .managed
        .iface_config_service
        .get_all_wan_iface_config()
        .await?
        .into_iter()
        .map(|c| c.name)
        .collect();

    let pppd_ifaces: Vec<String> = state
        .managed
        .wan_link_service
        .list()
        .await?
        .into_iter()
        .filter_map(|link| match link.session.kind {
            landscape_common::domain::wan::link::WanLinkKind::Pppd { ppp_iface_name, .. } => {
                Some(ppp_iface_name)
            }
            _ => None,
        })
        .collect();

    for ppp_iface_name in pppd_ifaces {
        if !names.iter().any(|n| n == &ppp_iface_name) {
            names.push(ppp_iface_name);
        }
    }

    LandscapeApiResp::success(names)
}

#[utoipa::path(
    post,
    path = "/manage/{iface_name}",
    tag = "Interfaces",
    summary = "Start managing an interface",
    operation_id = "manage_iface",
    request_body = ManageIface,
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success"))
)]
async fn manage_ifaces(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
    JsonBody(request): JsonBody<ManageIface>,
) -> LandscapeApiResult<()> {
    let wan = request.zone == IfaceZoneType::Wan;
    state.managed.iface_config_service.manage_dev(iface_name.clone(), request).await?;
    if wan {
        ensure_wan_link_local(&iface_name).await;
    }
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/manage/{iface_name}",
    tag = "Interfaces",
    summary = "Stop managing an interface",
    operation_id = "unmanage_iface",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Released without deleting the system device"))
)]
async fn unmanage_iface(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.unmanage_dev(&iface_name).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/{iface_name}/create_dev",
    tag = "Interfaces",
    summary = "Create a network device",
    operation_id = "create_dev",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success"))
)]
async fn create_dev(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.create_dev(iface_name).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/{iface_name}",
    tag = "Interfaces",
    summary = "Delete an offline interface configuration",
    operation_id = "delete_iface",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success"))
)]
async fn delete_iface(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<()> {
    let deleted = state.managed.iface_config_service.delete_offline_iface(iface_name).await?;
    state.apply_iface_cascade_deleted(deleted).await;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/bridge/{bridge_name}",
    tag = "Interfaces",
    summary = "Delete a network bridge",
    operation_id = "delete_bridge",
    params(("bridge_name" = String, Path, description = "Bridge name")),
    responses((status = 200, description = "Success"))
)]
async fn delete_bridge(
    State(state): State<LandscapeApp>,
    Path(bridge_name): Path<String>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.ensure_deletable_bridge(&bridge_name).await?;
    state.stop_iface_services(&bridge_name).await;
    let deleted = state.managed.iface_config_service.delete_bridge(bridge_name).await?;
    state.apply_iface_cascade_deleted(deleted).await;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/vlan",
    tag = "Interfaces",
    summary = "Create a VLAN interface",
    operation_id = "create_vlan",
    request_body = VlanCreate,
    responses((status = 200, description = "Success"))
)]
async fn create_vlan(
    State(state): State<LandscapeApp>,
    JsonBody(vlan_create_request): JsonBody<VlanCreate>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.create_vlan(vlan_create_request).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/vlan/{vlan_name}",
    tag = "Interfaces",
    summary = "Delete a VLAN interface",
    operation_id = "delete_vlan",
    params(("vlan_name" = String, Path, description = "VLAN interface name")),
    responses((status = 200, description = "Success"))
)]
async fn delete_vlan(
    State(state): State<LandscapeApp>,
    Path(vlan_name): Path<String>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.ensure_deletable_vlan(&vlan_name).await?;
    state.stop_iface_services(&vlan_name).await;
    let deleted = state.managed.iface_config_service.delete_vlan(vlan_name).await?;
    state.apply_iface_cascade_deleted(deleted).await;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/controller",
    tag = "Interfaces",
    summary = "Set the controller for an interface",
    operation_id = "set_controller",
    request_body = AddController,
    responses((status = 200, description = "Success"))
)]
async fn set_controller(
    State(state): State<LandscapeApp>,
    JsonBody(controller): JsonBody<AddController>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.set_controller(controller).await?;
    LandscapeApiResp::success(())
}

// 切换 网卡 所属区域
#[utoipa::path(
    post,
    path = "/zone",
    tag = "Interfaces",
    summary = "Change the network zone of an interface",
    operation_id = "change_zone",
    request_body = ChangeZone,
    responses((status = 200, description = "Success"))
)]
async fn change_zone(
    State(state): State<LandscapeApp>,
    JsonBody(change_zone): JsonBody<ChangeZone>,
) -> LandscapeApiResult<()> {
    let deleted = state.managed.iface_config_service.change_zone(change_zone.clone()).await?;
    state.apply_iface_cascade_deleted(deleted).await;
    if change_zone.zone == IfaceZoneType::Wan {
        ensure_wan_link_local(&change_zone.iface_name).await;
    }
    LandscapeApiResp::success(())
}

async fn ensure_wan_link_local(name: &str) {
    if get_existing_linklocal(name).is_none()
        && let Some(iface) = get_iface_by_name(name).await
        && let Some(ref mac) = iface.mac
    {
        let ll = mac.to_ipv6_link_local();
        if !set_iface_ip_no_limit(name, IpAddr::V6(ll), 64).await {
            error!("Failed to set link-local address {ll} on {name}");
        }
    }
}

#[utoipa::path(
    post,
    path = "/{iface_name}/status/{status}",
    tag = "Interfaces",
    summary = "Bring an interface up or down",
    operation_id = "change_dev_status",
    params(
        ("iface_name" = String, Path, description = "Interface name"),
        ("status" = bool, Path, description = "Enable in boot")
    ),
    responses((status = 200, description = "Success"))
)]
async fn change_dev_status(
    State(state): State<LandscapeApp>,
    Path((iface_name, enable_in_boot)): Path<(String, bool)>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.change_dev_status(iface_name, enable_in_boot).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/{iface_name}/boot/{status}",
    tag = "Interfaces",
    summary = "Set whether an interface starts at boot",
    operation_id = "change_dev_boot_status",
    params(
        ("iface_name" = String, Path, description = "Interface name"),
        ("status" = bool, Path, description = "Enable in boot")
    ),
    responses((status = 200, description = "Success"))
)]
async fn change_dev_boot_status(
    State(state): State<LandscapeApp>,
    Path((iface_name, enable_in_boot)): Path<(String, bool)>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.change_dev_boot_status(iface_name, enable_in_boot).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/{iface_name}/wifi_mode/{mode}",
    tag = "Interfaces",
    summary = "Change the wireless interface mode",
    operation_id = "change_wifi_mode",
    params(
        ("iface_name" = String, Path, description = "Interface name"),
        ("mode" = WifiMode, Path, description = "WiFi mode")
    ),
    responses((status = 200, description = "Success"))
)]
async fn change_wifi_mode(
    State(state): State<LandscapeApp>,
    Path((iface_name, mode)): Path<(String, WifiMode)>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.change_wifi_mode(iface_name, mode).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/{iface_name}/cpu_balance",
    tag = "Interfaces",
    summary = "Get CPU steering settings for an interface",
    operation_id = "get_cpu_balance",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<IfaceCpuSoftBalance>>))
)]
async fn get_cpu_balance(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<Option<IfaceCpuSoftBalance>> {
    let iface = state.managed.iface_config_service.get_iface_config(iface_name).await?;
    LandscapeApiResp::success(iface.and_then(|iface| iface.xps_rps))
}

#[utoipa::path(
    post,
    path = "/{iface_name}/cpu_balance",
    tag = "Interfaces",
    summary = "Configure CPU steering for an interface",
    operation_id = "set_cpu_balance",
    params(("iface_name" = String, Path, description = "Interface name")),
    request_body = Option<IfaceCpuSoftBalance>,
    responses((status = 200, description = "Success"))
)]
async fn set_cpu_balance(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
    JsonBody(balance): JsonBody<Option<IfaceCpuSoftBalance>>,
) -> LandscapeApiResult<()> {
    state.managed.iface_config_service.change_cpu_balance(iface_name, balance).await?;
    LandscapeApiResp::success(())
}
