use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::lan::ipv6::{
    LanIPv6Error, LanIPv6ServiceConfigV2, validate_global_prefix_conflicts,
};
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use landscape_common::database::ServiceConfigError;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

use landscape_common::domain::lan::ipv6::api::{ApiLanIPv6ServiceConfigV2, fill_pd_depend_ifaces};

pub fn get_lan_ipv6_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_all_status))
        .routes(routes!(get_all_lan_ipv6_configs))
        .routes(routes!(handle_lan_ipv6))
        .routes(routes!(get_lan_ipv6_config, delete_and_stop_lan_ipv6))
}

#[utoipa::path(
    get,
    path = "/lan_ipv6/status",
    tag = "LAN IPv6",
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
    operation_id = "get_all_lan_ipv6_configs",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ApiLanIPv6ServiceConfigV2>>))
)]
async fn get_all_lan_ipv6_configs(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ApiLanIPv6ServiceConfigV2>> {
    LandscapeApiResp::success(
        state
            .managed
            .lan_ipv6_service
            .list()
            .await
            .unwrap_or_default()
            .into_iter()
            .map(Into::into)
            .collect(),
    )
}

#[utoipa::path(
    get,
    path = "/lan_ipv6/{iface_name}",
    tag = "LAN IPv6",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<ApiLanIPv6ServiceConfigV2>),
        (status = 404, description = "Not found")
    )
)]
async fn get_lan_ipv6_config(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<ApiLanIPv6ServiceConfigV2> {
    if let Some(iface_config) = state.managed.lan_ipv6_service.get_config_by_name(iface_name).await
    {
        LandscapeApiResp::success(iface_config.into())
    } else {
        Err(ServiceConfigError::NotFound { service_name: "LAN IPv6" })?
    }
}

#[utoipa::path(
    put,
    path = "/lan_ipv6",
    tag = "LAN IPv6",
    request_body = ApiLanIPv6ServiceConfigV2,
    responses((status = 200, description = "Success"))
)]
async fn handle_lan_ipv6(
    State(state): State<LandscapeApp>,
    JsonBody(payload): JsonBody<ApiLanIPv6ServiceConfigV2>,
) -> LandscapeApiResult<()> {
    let mut config: LanIPv6ServiceConfigV2 = payload.into();
    let links = state.managed.wan_link_service.get_store().net_iface_map().await?;
    fill_pd_depend_ifaces(&mut config, &links)?;
    let pd_contexts = state.managed.wan_link_service.get_pd_prefix_contexts().await;
    let existing_configs: Vec<LanIPv6ServiceConfigV2> =
        state.managed.lan_ipv6_service.list().await.unwrap_or_default();
    validate_global_prefix_conflicts(&config, &existing_configs, Some(&pd_contexts))
        .map_err(LanIPv6Error::from)?;
    config.config.validate_with_pd_context(Some(&pd_contexts))?;

    state.managed.lan_ipv6_service.save_config(config).await?;
    state.managed.static_nat6_mapping_service.request_refresh();
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/lan_ipv6/{iface_name}",
    tag = "LAN IPv6",
    params(("iface_name" = String, Path, description = "Interface name")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_and_stop_lan_ipv6(
    State(state): State<LandscapeApp>,
    Path(iface_name): Path<String>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    let result = state.managed.lan_ipv6_service.delete_and_stop_iface_service(iface_name).await?;
    state.managed.static_nat6_mapping_service.request_refresh();
    LandscapeApiResp::success(result)
}
