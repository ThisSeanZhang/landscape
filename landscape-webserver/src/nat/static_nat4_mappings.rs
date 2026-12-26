use axum::extract::{Path, Query, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::static_nat::config::PortConflictCheckResponse;
use landscape_common::domain::static_nat::config4::{
    CreateStaticNat4MappingConfig, StaticNat4MappingConfig, StaticNat4MappingConfigView,
    UpdateStaticNat4MappingConfig,
};
use landscape_common::domain::static_nat::error::StaticNatConfigError;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_static_nat_mapping_v4_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_static_nat_mappings_v4, add_static_nat_mapping_v4))
        .routes(routes!(
            get_static_nat_mapping_v4,
            update_static_nat_mapping_v4,
            del_static_nat_mapping_v4
        ))
        .routes(routes!(add_many_static_nat_mappings_v4))
        .routes(routes!(check_static_nat_v4_conflict))
}

#[utoipa::path(
    get,
    path = "/static_mappings/v4",
    tag = "Static NAT Mappings",
    summary = "List static IPv4 NAT mappings",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<StaticNat4MappingConfigView>>))
)]
async fn get_static_nat_mappings_v4(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<StaticNat4MappingConfigView>> {
    let result: Vec<StaticNat4MappingConfigView> = state
        .managed
        .static_nat4_mapping_service
        .list()
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/static_mappings/v4/{id}",
    tag = "Static NAT Mappings",
    summary = "Get a static IPv4 NAT mapping",
    params(("id" = Uuid, Path, description = "Static NAT mapping v4 ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<StaticNat4MappingConfigView>),
        (status = 404, description = "Not found")
    )
)]
async fn get_static_nat_mapping_v4(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<StaticNat4MappingConfigView> {
    LandscapeApiResp::success(
        state.managed.static_nat4_mapping_service.find_or_err(id).await?.into(),
    )
}

#[utoipa::path(
    post,
    path = "/static_mappings/v4",
    tag = "Static NAT Mappings",
    summary = "Create a static IPv4 NAT mapping",
    request_body = CreateStaticNat4MappingConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<StaticNat4MappingConfigView>))
)]
async fn add_static_nat_mapping_v4(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<CreateStaticNat4MappingConfig>,
) -> LandscapeApiResult<StaticNat4MappingConfigView> {
    let config: StaticNat4MappingConfig = config.into();
    let result = state.managed.static_nat4_mapping_service.insert(config).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    put,
    path = "/static_mappings/v4/{id}",
    tag = "Static NAT Mappings",
    summary = "Update a static IPv4 NAT mapping",
    params(("id" = Uuid, Path, description = "Static NAT mapping v4 ID")),
    request_body = UpdateStaticNat4MappingConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<StaticNat4MappingConfigView>),
        (status = 404, description = "Not found")
    )
)]
async fn update_static_nat_mapping_v4(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(body): JsonBody<UpdateStaticNat4MappingConfig>,
) -> LandscapeApiResult<StaticNat4MappingConfigView> {
    // Path id wins; update_at must echo the client's last-seen version.
    let mut config: StaticNat4MappingConfig = body.into();
    config.id = id;
    let result = state.managed.static_nat4_mapping_service.update(config).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    post,
    path = "/static_mappings/v4/batch",
    tag = "Static NAT Mappings",
    summary = "Create static IPv4 NAT mappings in bulk",
    request_body = Vec<CreateStaticNat4MappingConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_static_nat_mappings_v4(
    State(state): State<LandscapeApp>,
    JsonBody(configs): JsonBody<Vec<CreateStaticNat4MappingConfig>>,
) -> LandscapeApiResult<()> {
    let configs: Vec<StaticNat4MappingConfig> = configs.into_iter().map(Into::into).collect();
    state.managed.static_nat4_mapping_service.insert_many(configs).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/static_mappings/v4/{id}",
    tag = "Static NAT Mappings",
    summary = "Delete a static IPv4 NAT mapping",
    params(("id" = Uuid, Path, description = "Static NAT mapping v4 ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_static_nat_mapping_v4(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.static_nat4_mapping_service.delete(id).await?;
    LandscapeApiResp::success(())
}

#[derive(serde::Deserialize)]
struct CheckConflictQuery {
    wan_port: u16,
    protocols: String,
}

#[utoipa::path(
    get,
    path = "/static_mappings/v4/check-conflict",
    tag = "Static NAT Mappings",
    summary = "Check for conflicting IPv4 NAT mappings",
    params(
        ("wan_port" = u16, Query, description = "WAN port to check for dynamic range conflict"),
        ("protocols" = String, Query, description = "Comma-separated protocol numbers (6=TCP, 17=UDP)")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<PortConflictCheckResponse>))
)]
async fn check_static_nat_v4_conflict(
    State(state): State<LandscapeApp>,
    Query(params): Query<CheckConflictQuery>,
) -> LandscapeApiResult<PortConflictCheckResponse> {
    let protocols: Vec<u8> =
        params.protocols.split(',').filter_map(|s| s.trim().parse().ok()).collect();

    match state
        .managed
        .static_nat4_mapping_service
        .check_port_conflict(params.wan_port, &protocols)
        .await?
    {
        Some(StaticNatConfigError::PortConflict { port, iface_name, protocol, start, end }) => {
            LandscapeApiResp::success(PortConflictCheckResponse {
                conflict: true,
                port: Some(port),
                protocol: Some(protocol),
                iface_name: Some(iface_name),
                start: Some(start),
                end: Some(end),
            })
        }
        _ => LandscapeApiResp::success(PortConflictCheckResponse {
            conflict: false,
            port: None,
            protocol: None,
            iface_name: None,
            start: None,
            end: None,
        }),
    }
}
