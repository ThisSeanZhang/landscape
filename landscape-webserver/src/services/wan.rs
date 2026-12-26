use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::wan::route::RouteWanServiceConfig;
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_route_wan_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_all_route_wan_status))
        .routes(routes!(create_wan_config))
        .routes(routes!(get_route_wan_config, update_wan_config, delete_and_stop_route_wan))
}

#[utoipa::path(
    get,
    path = "/wan/status",
    tag = "Route WAN",
    summary = "List WAN routing service statuses",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, ServiceStatus>>))
)]
async fn get_all_route_wan_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, ServiceStatus>> {
    LandscapeApiResp::success(state.managed.route_wan_service.get_all_status().await)
}

#[utoipa::path(
    get,
    path = "/wan/{iface_name}",
    tag = "Route WAN",
    summary = "Get WAN routing settings for an interface",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<RouteWanServiceConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_route_wan_config(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<RouteWanServiceConfig> {
    LandscapeApiResp::success(state.managed.route_wan_service.find_or_err(iface_name).await?)
}

#[utoipa::path(
    post,
    path = "/wan",
    tag = "Route WAN",
    summary = "Configure WAN routing for an interface",
    request_body = RouteWanServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn create_wan_config(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<RouteWanServiceConfig>,
) -> LandscapeApiResult<()> {
    state.managed.route_wan_service.insert_service_config(config).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    put,
    path = "/wan/{iface_name}",
    params(("iface_name" = String, Path)),
    tag = "Route WAN",
    summary = "Update WAN routing settings for an interface",
    request_body = RouteWanServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn update_wan_config(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
    JsonBody(mut config): JsonBody<RouteWanServiceConfig>,
) -> LandscapeApiResult<()> {
    config.iface_name = iface_name;
    state.managed.route_wan_service.update_service_config(config).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/wan/{iface_name}",
    tag = "Route WAN",
    summary = "Stop WAN routing and remove its configuration",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_and_stop_route_wan(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    LandscapeApiResp::success(
        state.managed.route_wan_service.delete_and_stop_service(iface_name).await?,
    )
}
