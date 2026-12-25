use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_route_lan_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_lan_network_choices))
        .routes(routes!(list_orphan_lan_services))
        .routes(routes!(assign_orphan_lan_service))
        .routes(routes!(delete_orphan_lan_service))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct LanNetworkChoice {
    id: uuid::Uuid,
    name: String,
    vid: Option<u16>,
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
    summary = "List available LAN networks for service assignment",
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
                vid: (n.vid != 0).then_some(n.vid),
                iface_name: n.iface_name,
            })
            .collect(),
    )
}

#[utoipa::path(get, path="/lan/orphans", tag="Route LAN",
    summary = "List services without a LAN assignment",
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
    summary = "Assign an orphaned service to a LAN",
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
    }
    app.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(delete, path="/lan/orphans/{id}", tag="Route LAN",
    summary = "Delete an unassigned LAN service",
    params(("id" = uuid::Uuid, Path)), responses((status=200, description="Deleted")))]
async fn delete_orphan_lan_service(
    State(app): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
) -> LandscapeApiResult<()> {
    app.managed.lan_network_service.delete_orphan(id).await?;
    LandscapeApiResp::success(())
}
