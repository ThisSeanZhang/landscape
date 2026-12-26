use landscape_common::database::store::WriteMode;
use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::lan::dhcpv4::config::Dhcpv4ServiceConfig;
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dhcp_v4_service_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_all_iface_service_status))
        .routes(routes!(create_dhcp_v4_config))
        .routes(routes!(
            get_iface_service_config,
            update_dhcp_v4_config,
            delete_and_stop_iface_service
        ))
}

#[utoipa::path(
    get,
    path = "/dhcp_v4/status",
    tag = "DHCPv4",
    summary = "List DHCPv4 service statuses",
    operation_id = "get_all_dhcp_v4_service_status",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, ServiceStatus>>))
)]
async fn get_all_iface_service_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, ServiceStatus>> {
    LandscapeApiResp::success(state.managed.dhcp_v4_server_service.get_all_status().await)
}

#[utoipa::path(
    get,
    path = "/dhcp_v4/{lan_network_id}",
    tag = "DHCPv4",
    summary = "Get DHCPv4 settings for a LAN",
    operation_id = "get_dhcp_v4_service_config",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<Dhcpv4ServiceConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_iface_service_config(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<Dhcpv4ServiceConfig> {
    LandscapeApiResp::success(
        state.managed.dhcp_v4_server_service.find_or_err(lan_network_id).await?,
    )
}

#[utoipa::path(
    post,
    path = "/dhcp_v4",
    tag = "DHCPv4",
    summary = "Configure DHCPv4 for a LAN",
    request_body = Dhcpv4ServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn create_dhcp_v4_config(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<Dhcpv4ServiceConfig>,
) -> LandscapeApiResult<()> {
    write_config(state, config, WriteMode::Insert).await
}

#[utoipa::path(
    put,
    path = "/dhcp_v4/{lan_network_id}",
    params(("lan_network_id" = uuid::Uuid, Path)),
    tag = "DHCPv4",
    summary = "Update DHCPv4 settings for a LAN",
    request_body = Dhcpv4ServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn update_dhcp_v4_config(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
    JsonBody(mut config): JsonBody<Dhcpv4ServiceConfig>,
) -> LandscapeApiResult<()> {
    config.lan_network_id = lan_network_id;
    write_config(state, config, WriteMode::Update).await
}

async fn write_config(
    state: LandscapeApp,
    config: Dhcpv4ServiceConfig,
    mode: WriteMode,
) -> LandscapeApiResult<()> {
    let mut applied = state.managed.lan_lifecycle.state.lock().await;
    state.managed.dhcp_v4_server_service.write_service_config(config, mode).await?;
    state.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/dhcp_v4/{lan_network_id}",
    tag = "DHCPv4",
    summary = "Stop DHCPv4 and remove its configuration",
    operation_id = "delete_and_stop_dhcp_v4_service",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_and_stop_iface_service(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    let mut applied = state.managed.lan_lifecycle.state.lock().await;
    let result =
        state.managed.dhcp_v4_server_service.delete_and_stop_service(lan_network_id).await?;
    state.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(result)
}
