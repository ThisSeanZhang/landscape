use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::wan::shaper::{
    CreateWanLinkShaperConfig, UpdateWanLinkShaperConfig, WanLinkShaperConfig,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_wan_shaper_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().routes(routes!(list_wan_shapers, create_wan_shaper)).routes(routes!(
        get_wan_shaper,
        update_wan_shaper,
        delete_wan_shaper
    ))
}

#[utoipa::path(
    get,
    path = "/wan-link-shapers",
    tag = "WAN Shaper",
    summary = "List WAN traffic shapers",
    operation_id = "list_wan_shapers",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<WanLinkShaperConfig>>))
)]
async fn list_wan_shapers(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<WanLinkShaperConfig>> {
    LandscapeApiResp::success(state.managed.wan_shaper_service.list().await?)
}

#[utoipa::path(
    get,
    path = "/wan-link-shapers/{id}",
    tag = "WAN Shaper",
    summary = "Get a WAN traffic shaper",
    operation_id = "get_wan_shaper",
    params(("id" = Uuid, Path, description = "WAN link shaper config ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanLinkShaperConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_wan_shaper(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<WanLinkShaperConfig> {
    LandscapeApiResp::success(state.managed.wan_shaper_service.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/wan-link-shapers",
    tag = "WAN Shaper",
    summary = "Create a WAN traffic shaper",
    operation_id = "create_wan_shaper",
    request_body = CreateWanLinkShaperConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<WanLinkShaperConfig>))
)]
async fn create_wan_shaper(
    State(state): State<LandscapeApp>,
    JsonBody(payload): JsonBody<CreateWanLinkShaperConfig>,
) -> LandscapeApiResult<WanLinkShaperConfig> {
    // id/update_at are server-assigned by the DTO conversion; the store
    // validates the link reference and the one-shaper-per-link rule.
    let payload: WanLinkShaperConfig = payload.into();
    LandscapeApiResp::success(state.managed.wan_shaper_service.insert(payload).await?)
}

#[utoipa::path(
    put,
    path = "/wan-link-shapers/{id}",
    tag = "WAN Shaper",
    summary = "Update a WAN traffic shaper",
    operation_id = "update_wan_shaper",
    params(("id" = Uuid, Path, description = "WAN link shaper config ID")),
    request_body = UpdateWanLinkShaperConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanLinkShaperConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn update_wan_shaper(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(body): JsonBody<UpdateWanLinkShaperConfig>,
) -> LandscapeApiResult<WanLinkShaperConfig> {
    // Path id wins; update_at must echo the client's last-seen version.
    let mut payload: WanLinkShaperConfig = body.into();
    payload.id = id;
    LandscapeApiResp::success(state.managed.wan_shaper_service.update(payload).await?)
}

#[utoipa::path(
    delete,
    path = "/wan-link-shapers/{id}",
    tag = "WAN Shaper",
    summary = "Delete a WAN traffic shaper",
    operation_id = "delete_wan_shaper",
    params(("id" = Uuid, Path, description = "WAN link shaper config ID")),
    responses(
        (status = 200, description = "Deleted"),
        (status = 404, description = "Not found")
    )
)]
async fn delete_wan_shaper(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.wan_shaper_service.delete_or_err(id).await?;
    LandscapeApiResp::success(())
}
