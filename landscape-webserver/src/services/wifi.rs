use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::lan::wifi::WifiServiceConfig;
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_wifi_service_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_all_iface_service_status))
        .routes(routes!(create_wifi_config))
        .routes(routes!(
            get_iface_service_config,
            update_wifi_config,
            delete_and_stop_iface_service
        ))
}

#[utoipa::path(
    get,
    path = "/wifi/status",
    tag = "WiFi",
    summary = "List Wi-Fi service statuses",
    operation_id = "get_all_wifi_service_status",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, ServiceStatus>>))
)]
async fn get_all_iface_service_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, ServiceStatus>> {
    LandscapeApiResp::success(state.managed.wifi_service.get_all_status().await)
}

#[utoipa::path(
    get,
    path = "/wifi/{iface_name}",
    tag = "WiFi",
    summary = "Get Wi-Fi settings for an interface",
    operation_id = "get_wifi_service_config",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WifiServiceConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_iface_service_config(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<WifiServiceConfig> {
    LandscapeApiResp::success(state.managed.wifi_service.find_or_err(iface_name).await?)
}

#[utoipa::path(
    post,
    path = "/wifi",
    tag = "WiFi",
    summary = "Configure Wi-Fi on an interface",
    request_body = WifiServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn create_wifi_config(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<WifiServiceConfig>,
) -> LandscapeApiResult<()> {
    state.managed.wifi_service.insert_service_config(config).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    put,
    path = "/wifi/{iface_name}",
    params(("iface_name" = String, Path)),
    tag = "WiFi",
    summary = "Update Wi-Fi settings for an interface",
    request_body = WifiServiceConfig,
    responses((status = 200, description = "Success"))
)]
async fn update_wifi_config(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
    JsonBody(mut config): JsonBody<WifiServiceConfig>,
) -> LandscapeApiResult<()> {
    config.iface_name = iface_name;
    state.managed.wifi_service.update_service_config(config).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/wifi/{iface_name}",
    tag = "WiFi",
    summary = "Stop Wi-Fi and remove its configuration",
    operation_id = "delete_and_stop_wifi_service",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_and_stop_iface_service(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    LandscapeApiResp::success(state.managed.wifi_service.delete_and_stop_service(iface_name).await?)
}
