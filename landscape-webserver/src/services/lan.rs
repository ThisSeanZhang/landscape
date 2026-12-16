use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::lan::route::RouteLanServiceConfig;
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_route_lan_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_lan_network_choices))
        .routes(routes!(list_orphan_lan_services))
        .routes(routes!(assign_orphan_lan_service))
        .routes(routes!(delete_orphan_lan_service))
        .routes(routes!(get_all_route_lan_status))
        .routes(routes!(handle_route_lan_status))
        .routes(routes!(get_route_lan_config, delete_and_stop_route_lan))
}

#[utoipa::path(
    get,
    path = "/lan/status",
    tag = "Route LAN",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, ServiceStatus>>))
)]
async fn get_all_route_lan_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, ServiceStatus>> {
    LandscapeApiResp::success(state.managed.route_lan_service.get_all_status().await)
}

#[utoipa::path(
    get,
    path = "/lan/{lan_network_id}",
    tag = "Route LAN",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<RouteLanServiceConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_route_lan_config(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<RouteLanServiceConfig> {
    LandscapeApiResp::success(state.managed.route_lan_service.find_or_err(lan_network_id).await?)
}

#[utoipa::path(
    put,
    path = "/lan",
    tag = "Route LAN",
    request_body = RouteLanServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn handle_route_lan_status(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<RouteLanServiceConfig>,
) -> LandscapeApiResult<()> {
    let mut applied = state.managed.lan_lifecycle.state.lock().await;
    state.managed.route_lan_service.handle_service_config(config).await?;
    state.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/lan/{lan_network_id}",
    tag = "Route LAN",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_and_stop_route_lan(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    let mut applied = state.managed.lan_lifecycle.state.lock().await;
    let status = state.managed.route_lan_service.delete_and_stop_service(lan_network_id).await?;
    state.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(status)
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct LanNetworkChoice {
    id: uuid::Uuid,
    name: String,
    vid: u16,
    iface_name: String,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct OrphanLanServiceInfo {
    id: uuid::Uuid,
    kind: String,
    iface_name: String,
    enable: bool,
}

#[utoipa::path(get, path="/lan/networks", tag="Route LAN",
    responses((status=200, description="Success", body=CommonApiResp<Vec<LanNetworkChoice>>)))]
async fn list_lan_network_choices(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<LanNetworkChoice>> {
    let networks = app.managed.lan_network_service.interfaces().await?;
    LandscapeApiResp::success(
        networks
            .into_iter()
            .map(|n| LanNetworkChoice {
                id: n.id,
                name: n.name,
                vid: n.vid,
                iface_name: n.iface_name,
            })
            .collect(),
    )
}

#[utoipa::path(get, path="/lan/orphans", tag="Route LAN",
    responses((status=200, description="Success", body=CommonApiResp<Vec<OrphanLanServiceInfo>>)))]
async fn list_orphan_lan_services(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<OrphanLanServiceInfo>> {
    let services = app.managed.lan_network_service.list_orphans().await?;
    LandscapeApiResp::success(
        services
            .into_iter()
            .map(|s| OrphanLanServiceInfo {
                id: s.id,
                kind: s.kind,
                iface_name: s.iface_name,
                enable: s.enable,
            })
            .collect(),
    )
}

#[utoipa::path(put, path="/lan/orphans/{id}/{lan_network_id}", tag="Route LAN",
    params(("id" = uuid::Uuid, Path), ("lan_network_id" = uuid::Uuid, Path)),
    responses((status=200, description="Assigned")))]
async fn assign_orphan_lan_service(
    State(app): State<LandscapeApp>,
    Path((id, lan_network_id)): Path<(uuid::Uuid, uuid::Uuid)>,
) -> LandscapeApiResult<()> {
    let mut applied = app.managed.lan_lifecycle.state.lock().await;
    use landscape_database::lan_network::AssignedService;
    let managed = &app.managed;
    let service = managed.lan_network_service.assign_orphan(id, lan_network_id).await?;
    match service {
        AssignedService::Dhcp(c) => {
            managed
                .dhcp_v4_server_service
                .get_service()
                .deliver_bounded(c, managed.dhcp_v4_server_service.deliver_timeout())
                .await
        }
        AssignedService::Ipv6(c) => {
            managed
                .lan_ipv6_service
                .get_service()
                .deliver_bounded(c, managed.lan_ipv6_service.deliver_timeout())
                .await
        }
        AssignedService::Route(c) => {
            managed
                .route_lan_service
                .get_service()
                .deliver_bounded(c, managed.route_lan_service.deliver_timeout())
                .await;
            app.apply_lan(&mut applied).await?;
        }
    }
    LandscapeApiResp::success(())
}

#[utoipa::path(delete, path="/lan/orphans/{id}", tag="Route LAN",
    params(("id" = uuid::Uuid, Path)), responses((status=200, description="Deleted")))]
async fn delete_orphan_lan_service(
    State(app): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
) -> LandscapeApiResult<()> {
    app.managed.lan_network_service.delete_orphan(id).await?;
    LandscapeApiResp::success(())
}
