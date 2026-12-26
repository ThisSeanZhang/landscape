use axum::extract::{Path, Query, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::wan::link::{
    CreatePortalProfile, PortalProfile, UpdatePortalProfile,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_portal_profile_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_portal_profiles, create_portal_profile))
        .routes(routes!(get_portal_profile, update_portal_profile, delete_portal_profile))
}

#[utoipa::path(
    get,
    path = "/portal-profiles",
    tag = "Portal Profiles",
    summary = "List WAN Portal profiles",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<PortalProfile>>))
)]
async fn list_portal_profiles(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<PortalProfile>> {
    LandscapeApiResp::success(app.managed.wan_link_service.portal_profiles.list().await?)
}

#[utoipa::path(
    get,
    path = "/portal-profiles/{id}",
    tag = "Portal Profiles",
    summary = "Get a WAN Portal profile",
    params(("id" = Uuid, Path, description = "Portal profile ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<PortalProfile>))
)]
async fn get_portal_profile(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<PortalProfile> {
    LandscapeApiResp::success(app.managed.wan_link_service.portal_profiles.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/portal-profiles",
    tag = "Portal Profiles",
    summary = "Create a WAN Portal profile",
    request_body = CreatePortalProfile,
    responses((status = 200, description = "Success", body = CommonApiResp<PortalProfile>))
)]
async fn create_portal_profile(
    State(app): State<LandscapeApp>,
    JsonBody(payload): JsonBody<CreatePortalProfile>,
) -> LandscapeApiResult<PortalProfile> {
    LandscapeApiResp::success(
        app.managed.wan_link_service.portal_profiles.insert(payload.into()).await?,
    )
}

#[utoipa::path(
    put,
    path = "/portal-profiles/{id}",
    tag = "Portal Profiles",
    summary = "Update a shared WAN Portal profile",
    params(("id" = Uuid, Path, description = "Portal profile ID")),
    request_body = UpdatePortalProfile,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<PortalProfile>),
        (status = 409, description = "Profile or linked WANs changed")
    )
)]
async fn update_portal_profile(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(body): JsonBody<UpdatePortalProfile>,
) -> LandscapeApiResult<PortalProfile> {
    let mut payload: PortalProfile = body.into();
    payload.id = id;
    LandscapeApiResp::success(app.managed.wan_link_service.portal_profiles.update(payload).await?)
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct DeletePortalProfileQuery {
    expected_update_at: Option<f64>,
}

#[utoipa::path(
    delete,
    path = "/portal-profiles/{id}",
    tag = "Portal Profiles",
    summary = "Delete an unreferenced WAN Portal profile",
    params(("id" = Uuid, Path, description = "Portal profile ID"), DeletePortalProfileQuery),
    responses(
        (status = 200, description = "Success"),
        (status = 409, description = "Profile changed or is still in use")
    )
)]
async fn delete_portal_profile(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    Query(query): Query<DeletePortalProfileQuery>,
) -> LandscapeApiResult<()> {
    app.managed
        .wan_link_service
        .portal_profiles
        .delete_profile(id, query.expected_update_at)
        .await?;
    LandscapeApiResp::success(())
}
