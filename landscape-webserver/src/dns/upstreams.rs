use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::dns::config::DnsUpstreamConfig;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dns_upstream_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_dns_upstreams, add_dns_upstream))
        .routes(routes!(add_many_dns_upstreams))
        .routes(routes!(get_dns_upstream, update_dns_upstream, del_dns_upstream))
}

#[utoipa::path(
    get,
    path = "/upstreams",
    tag = "DNS Upstreams",
    summary = "List upstream DNS servers",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DnsUpstreamConfig>>))
)]
async fn get_dns_upstreams(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DnsUpstreamConfig>> {
    let result = state.managed.dns_upstream_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/upstreams/{id}",
    tag = "DNS Upstreams",
    summary = "Get an upstream DNS server",
    params(("id" = Uuid, Path, description = "DNS upstream config ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<DnsUpstreamConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_dns_upstream(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DnsUpstreamConfig> {
    LandscapeApiResp::success(state.managed.dns_upstream_service.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/upstreams/batch",
    tag = "DNS Upstreams",
    summary = "Add upstream DNS servers in bulk",
    request_body = Vec<DnsUpstreamConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_dns_upstreams(
    State(state): State<LandscapeApp>,
    JsonBody(dns_upstreams): JsonBody<Vec<DnsUpstreamConfig>>,
) -> LandscapeApiResult<()> {
    state.managed.dns_upstream_service.insert_many(dns_upstreams).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/upstreams",
    tag = "DNS Upstreams",
    summary = "Add an upstream DNS server",
    request_body = DnsUpstreamConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<DnsUpstreamConfig>))
)]
async fn add_dns_upstream(
    State(state): State<LandscapeApp>,
    JsonBody(dns_upstream): JsonBody<DnsUpstreamConfig>,
) -> LandscapeApiResult<DnsUpstreamConfig> {
    let result = state.managed.dns_upstream_service.insert(dns_upstream).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    put,
    path = "/upstreams/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "DNS Upstreams",
    summary = "Update an upstream DNS server",
    request_body = DnsUpstreamConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<DnsUpstreamConfig>))
)]
async fn update_dns_upstream(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut dns_upstream): JsonBody<DnsUpstreamConfig>,
) -> LandscapeApiResult<DnsUpstreamConfig> {
    dns_upstream.id = id;
    let result = state.managed.dns_upstream_service.update(dns_upstream).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    delete,
    path = "/upstreams/{id}",
    tag = "DNS Upstreams",
    summary = "Remove an upstream DNS server",
    params(("id" = Uuid, Path, description = "DNS upstream config ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_dns_upstream(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.dns_upstream_service.delete(id).await?;
    LandscapeApiResp::success(())
}
