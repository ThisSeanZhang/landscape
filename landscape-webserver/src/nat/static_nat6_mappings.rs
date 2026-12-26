use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::static_nat::config6::{
    CreateStaticNat6MappingConfig, StaticNat6MappingConfig, StaticNat6MappingConfigView,
    UpdateStaticNat6MappingConfig,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_static_nat_mapping_v6_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_static_nat_mappings_v6, add_static_nat_mapping_v6))
        .routes(routes!(
            get_static_nat_mapping_v6,
            update_static_nat_mapping_v6,
            del_static_nat_mapping_v6
        ))
        .routes(routes!(add_many_static_nat_mappings_v6))
}

#[utoipa::path(
    get,
    path = "/static_mappings/v6",
    tag = "Static NAT Mappings",
    summary = "List static IPv6 NAT mappings",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<StaticNat6MappingConfigView>>))
)]
async fn get_static_nat_mappings_v6(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<StaticNat6MappingConfigView>> {
    let result: Vec<StaticNat6MappingConfigView> = state
        .managed
        .static_nat6_mapping_service
        .list()
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/static_mappings/v6/{id}",
    tag = "Static NAT Mappings",
    summary = "Get a static IPv6 NAT mapping",
    params(("id" = Uuid, Path, description = "Static NAT mapping v6 ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<StaticNat6MappingConfigView>),
        (status = 404, description = "Not found")
    )
)]
async fn get_static_nat_mapping_v6(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<StaticNat6MappingConfigView> {
    LandscapeApiResp::success(
        state.managed.static_nat6_mapping_service.find_or_err(id).await?.into(),
    )
}

#[utoipa::path(
    post,
    path = "/static_mappings/v6",
    tag = "Static NAT Mappings",
    summary = "Create a static IPv6 NAT mapping",
    request_body = CreateStaticNat6MappingConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<StaticNat6MappingConfigView>))
)]
async fn add_static_nat_mapping_v6(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<CreateStaticNat6MappingConfig>,
) -> LandscapeApiResult<StaticNat6MappingConfigView> {
    let config: StaticNat6MappingConfig = config.into();
    let result = state.managed.static_nat6_mapping_service.insert(config).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    put,
    path = "/static_mappings/v6/{id}",
    tag = "Static NAT Mappings",
    summary = "Update a static IPv6 NAT mapping",
    params(("id" = Uuid, Path, description = "Static NAT mapping v6 ID")),
    request_body = UpdateStaticNat6MappingConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<StaticNat6MappingConfigView>),
        (status = 404, description = "Not found")
    )
)]
async fn update_static_nat_mapping_v6(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(body): JsonBody<UpdateStaticNat6MappingConfig>,
) -> LandscapeApiResult<StaticNat6MappingConfigView> {
    // Path id wins; update_at must echo the client's last-seen version.
    let mut config: StaticNat6MappingConfig = body.into();
    config.id = id;
    let result = state.managed.static_nat6_mapping_service.update(config).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    post,
    path = "/static_mappings/v6/batch",
    tag = "Static NAT Mappings",
    summary = "Create static IPv6 NAT mappings in bulk",
    request_body = Vec<CreateStaticNat6MappingConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_static_nat_mappings_v6(
    State(state): State<LandscapeApp>,
    JsonBody(configs): JsonBody<Vec<CreateStaticNat6MappingConfig>>,
) -> LandscapeApiResult<()> {
    let configs: Vec<StaticNat6MappingConfig> = configs.into_iter().map(Into::into).collect();
    state.managed.static_nat6_mapping_service.insert_many(configs).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/static_mappings/v6/{id}",
    tag = "Static NAT Mappings",
    summary = "Delete a static IPv6 NAT mapping",
    params(("id" = Uuid, Path, description = "Static NAT mapping v6 ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_static_nat_mapping_v6(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.static_nat6_mapping_service.delete(id).await?;
    LandscapeApiResp::success(())
}
