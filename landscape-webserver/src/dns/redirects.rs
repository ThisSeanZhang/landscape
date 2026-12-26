use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::dns::redirect::{DNSRedirectRule, DynamicDnsRedirectBatch};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dns_redirect_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_dns_redirects, add_dns_redirects))
        .routes(routes!(add_many_dns_redirects))
        .routes(routes!(get_dynamic_dns_redirects, set_dynamic_dns_redirect_batch))
        .routes(routes!(get_dns_redirect, update_dns_redirect, del_dns_redirects))
}

#[utoipa::path(
    get,
    path = "/redirects",
    tag = "DNS Redirects",
    summary = "List DNS redirects",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DNSRedirectRule>>))
)]
async fn get_dns_redirects(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DNSRedirectRule>> {
    let result = state.managed.dns_redirect_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/redirects/{id}",
    tag = "DNS Redirects",
    summary = "Get a DNS redirect",
    params(("id" = Uuid, Path, description = "DNS redirect rule ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<DNSRedirectRule>),
        (status = 404, description = "Not found")
    )
)]
async fn get_dns_redirect(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DNSRedirectRule> {
    LandscapeApiResp::success(state.managed.dns_redirect_service.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/redirects/batch",
    tag = "DNS Redirects",
    summary = "Create DNS redirects in bulk",
    request_body = Vec<DNSRedirectRule>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_dns_redirects(
    State(state): State<LandscapeApp>,
    JsonBody(dns_redirects): JsonBody<Vec<DNSRedirectRule>>,
) -> LandscapeApiResult<()> {
    state.managed.dns_redirect_service.insert_many(dns_redirects).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/redirects/dynamic",
    tag = "DNS Redirects",
    summary = "List dynamic DNS redirects",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DynamicDnsRedirectBatch>>))
)]
async fn get_dynamic_dns_redirects(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DynamicDnsRedirectBatch>> {
    let result = state.managed.dns_redirect_service.list_dynamic_batches().await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/redirects/dynamic",
    tag = "DNS Redirects",
    summary = "Set a batch of dynamic DNS redirects",
    request_body = DynamicDnsRedirectBatch,
    responses((status = 200, description = "Success", body = CommonApiResp<DynamicDnsRedirectBatch>))
)]
async fn set_dynamic_dns_redirect_batch(
    State(state): State<LandscapeApp>,
    JsonBody(batch): JsonBody<DynamicDnsRedirectBatch>,
) -> LandscapeApiResult<DynamicDnsRedirectBatch> {
    let result = state.managed.dns_redirect_service.set_dynamic_batch(batch).await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/redirects",
    tag = "DNS Redirects",
    summary = "Create a DNS redirect",
    request_body = DNSRedirectRule,
    responses((status = 200, description = "Success", body = CommonApiResp<DNSRedirectRule>))
)]
async fn add_dns_redirects(
    State(state): State<LandscapeApp>,
    JsonBody(dns_redirect): JsonBody<DNSRedirectRule>,
) -> LandscapeApiResult<DNSRedirectRule> {
    let result = state.managed.dns_redirect_service.insert(dns_redirect).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    put,
    path = "/redirects/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "DNS Redirects",
    summary = "Update a DNS redirect",
    request_body = DNSRedirectRule,
    responses((status = 200, description = "Success", body = CommonApiResp<DNSRedirectRule>))
)]
async fn update_dns_redirect(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut dns_redirect): JsonBody<DNSRedirectRule>,
) -> LandscapeApiResult<DNSRedirectRule> {
    dns_redirect.id = id;
    let result = state.managed.dns_redirect_service.update(dns_redirect).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    delete,
    path = "/redirects/{id}",
    tag = "DNS Redirects",
    summary = "Delete a DNS redirect",
    params(("id" = Uuid, Path, description = "DNS redirect rule ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_dns_redirects(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.dns_redirect_service.delete(id).await?;
    LandscapeApiResp::success(())
}
