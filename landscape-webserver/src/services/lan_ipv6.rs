use landscape_common::database::store::WriteMode;
use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::lan::ipv6::LanIPv6ServiceConfigV2;
use landscape_common::domain::lan::ipv6::api::ApiLanIPv6ServiceConfigV2;
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_lan_ipv6_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_all_status))
        .routes(routes!(get_all_lan_ipv6_configs))
        .routes(routes!(create_lan_ipv6_config))
        .routes(routes!(get_lan_ipv6_config, update_lan_ipv6_config, delete_and_stop_lan_ipv6))
}

#[utoipa::path(
    get,
    path = "/lan_ipv6/status",
    tag = "LAN IPv6",
    summary = "List LAN IPv6 service statuses",
    operation_id = "get_all_lan_ipv6_status",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, ServiceStatus>>))
)]
async fn get_all_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, ServiceStatus>> {
    LandscapeApiResp::success(state.managed.lan_ipv6_service.get_all_status().await)
}

#[utoipa::path(
    get,
    path = "/lan_ipv6",
    tag = "LAN IPv6",
    summary = "List LAN IPv6 configurations",
    operation_id = "get_all_lan_ipv6_configs",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ApiLanIPv6ServiceConfigV2>>))
)]
async fn get_all_lan_ipv6_configs(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ApiLanIPv6ServiceConfigV2>> {
    LandscapeApiResp::success(
        state.managed.lan_ipv6_service.list().await?.into_iter().map(Into::into).collect(),
    )
}

#[utoipa::path(
    get,
    path = "/lan_ipv6/{lan_network_id}",
    tag = "LAN IPv6",
    summary = "Get IPv6 settings for a LAN",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<ApiLanIPv6ServiceConfigV2>),
        (status = 404, description = "Not found")
    )
)]
async fn get_lan_ipv6_config(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<ApiLanIPv6ServiceConfigV2> {
    LandscapeApiResp::success(
        state.managed.lan_ipv6_service.find_or_err(lan_network_id).await?.into(),
    )
}

#[utoipa::path(
    post,
    path = "/lan_ipv6",
    tag = "LAN IPv6",
    summary = "Configure IPv6 for a LAN",
    request_body = ApiLanIPv6ServiceConfigV2,
    responses((status = 200, description = "Success"))
)]
async fn create_lan_ipv6_config(
    State(state): State<LandscapeApp>,
    JsonBody(payload): JsonBody<ApiLanIPv6ServiceConfigV2>,
) -> LandscapeApiResult<()> {
    write_config(state, payload, WriteMode::Insert).await
}

#[utoipa::path(
    put,
    path = "/lan_ipv6/{lan_network_id}",
    params(("lan_network_id" = uuid::Uuid, Path)),
    tag = "LAN IPv6",
    summary = "Update IPv6 settings for a LAN",
    request_body = ApiLanIPv6ServiceConfigV2,
    responses((status = 200, description = "Success"))
)]
async fn update_lan_ipv6_config(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
    JsonBody(mut payload): JsonBody<ApiLanIPv6ServiceConfigV2>,
) -> LandscapeApiResult<()> {
    payload.lan_network_id = lan_network_id;
    write_config(state, payload, WriteMode::Update).await
}

async fn write_config(
    state: LandscapeApp,
    payload: ApiLanIPv6ServiceConfigV2,
    mode: WriteMode,
) -> LandscapeApiResult<()> {
    let mut applied = state.managed.lan_lifecycle.state.lock().await;
    let config: LanIPv6ServiceConfigV2 = payload.into();
    let pd_contexts = state.managed.wan_link_service.get_pd_prefix_contexts().await;
    config.config.validate_with_pd_context(Some(&pd_contexts))?;

    state.managed.lan_ipv6_service.write_service_config(config, mode).await?;
    state.managed.static_nat6_mapping_service.request_refresh();
    state.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/lan_ipv6/{lan_network_id}",
    tag = "LAN IPv6",
    summary = "Stop LAN IPv6 and remove its configuration",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_and_stop_lan_ipv6(
    State(state): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    let mut applied = state.managed.lan_lifecycle.state.lock().await;
    let result = state.managed.lan_ipv6_service.delete_and_stop_service(lan_network_id).await?;
    state.managed.static_nat6_mapping_service.request_refresh();
    state.apply_lan(&mut applied).await?;
    LandscapeApiResp::success(result)
}
