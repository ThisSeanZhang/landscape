use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::dns::provider_profile::{
    DnsProviderCredentialCheckRequest, DnsProviderCredentialCheckResult, DnsProviderProfile,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dns_provider_profile_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_provider_profiles, create_provider_profile))
        .routes(routes!(validate_provider_profile))
        .routes(routes!(get_provider_profile, update_provider_profile, delete_provider_profile))
}

#[utoipa::path(
    get,
    path = "/provider_profiles",
    tag = "DNS Provider Profiles",
    summary = "List DNS provider profiles",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DnsProviderProfile>>))
)]
async fn list_provider_profiles(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DnsProviderProfile>> {
    LandscapeApiResp::success(app.managed.dns_provider_profile_service.list().await?)
}

#[utoipa::path(
    get,
    path = "/provider_profiles/{id}",
    tag = "DNS Provider Profiles",
    summary = "Get a DNS provider profile",
    params(("id" = Uuid, Path, description = "DNS provider profile ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<DnsProviderProfile>>))
)]
async fn get_provider_profile(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<Option<DnsProviderProfile>> {
    LandscapeApiResp::success(app.managed.dns_provider_profile_service.find_by_id(id).await?)
}

#[utoipa::path(
    post,
    path = "/provider_profiles",
    tag = "DNS Provider Profiles",
    summary = "Create a DNS provider profile",
    request_body = DnsProviderProfile,
    responses((status = 200, description = "Success", body = CommonApiResp<DnsProviderProfile>))
)]
async fn create_provider_profile(
    State(app): State<LandscapeApp>,
    JsonBody(payload): JsonBody<DnsProviderProfile>,
) -> LandscapeApiResult<DnsProviderProfile> {
    LandscapeApiResp::success(app.managed.dns_provider_profile_service.insert(payload).await?)
}

#[utoipa::path(
    post,
    path = "/provider_profiles/validate",
    tag = "DNS Provider Profiles",
    summary = "Validate a DNS provider profile",
    request_body = DnsProviderCredentialCheckRequest,
    responses((status = 200, description = "Success", body = CommonApiResp<DnsProviderCredentialCheckResult>))
)]
async fn validate_provider_profile(
    State(app): State<LandscapeApp>,
    JsonBody(payload): JsonBody<DnsProviderCredentialCheckRequest>,
) -> LandscapeApiResult<DnsProviderCredentialCheckResult> {
    LandscapeApiResp::success(
        app.managed.dns_provider_profile_service.validate_credentials(payload).await?,
    )
}

#[utoipa::path(
    put,
    path = "/provider_profiles/{id}",
    tag = "DNS Provider Profiles",
    summary = "Update a DNS provider profile",
    params(("id" = Uuid, Path, description = "DNS provider profile ID")),
    request_body = DnsProviderProfile,
    responses((status = 200, description = "Success", body = CommonApiResp<DnsProviderProfile>))
)]
async fn update_provider_profile(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(mut payload): JsonBody<DnsProviderProfile>,
) -> LandscapeApiResult<DnsProviderProfile> {
    payload.id = id;
    LandscapeApiResp::success(app.managed.dns_provider_profile_service.update(payload).await?)
}

#[utoipa::path(
    delete,
    path = "/provider_profiles/{id}",
    tag = "DNS Provider Profiles",
    summary = "Delete a DNS provider profile",
    params(("id" = Uuid, Path, description = "DNS provider profile ID")),
    responses((status = 200, description = "Success"))
)]
async fn delete_provider_profile(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    app.managed.dns_provider_profile_service.delete(id).await?;
    LandscapeApiResp::success(())
}
