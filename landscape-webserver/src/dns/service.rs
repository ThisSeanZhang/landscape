use axum::extract::{Path, Query, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::FlowId;
use landscape_common::domain::dns::check::{CheckChainDnsResult, CheckDnsReq};
use landscape_common::domain::dns::error::DnsConfigError;
use landscape_common::domain::dns::{DnsServiceStatus, FlowDnsStatus};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;

use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dns_service_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_dns_service_status, start_dns_service, stop_dns_service))
        .routes(routes!(get_dns_flow_statuses))
        .routes(routes!(get_dns_flow_status))
        .routes(routes!(check_domain, invalidate_domain_cache, refresh_domain_cache))
}

#[utoipa::path(
    get,
    path = "/service",
    tag = "DNS Service",
    summary = "Get DNS service status",
    operation_id = "get_dns_service_status",
    responses((status = 200, description = "Success", body = CommonApiResp<DnsServiceStatus>))
)]
async fn get_dns_service_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<DnsServiceStatus> {
    LandscapeApiResp::success(state.system.dns_service.get_status().await)
}

#[utoipa::path(
    get,
    path = "/service/flows",
    tag = "DNS Service",
    operation_id = "get_dns_flow_statuses",
    summary = "List per-flow DNS runtime status",
    responses((
        status = 200,
        description = "Per-flow DNS runtime state",
        body = CommonApiResp<Vec<FlowDnsStatus>>
    ))
)]
async fn get_dns_flow_statuses(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<FlowDnsStatus>> {
    LandscapeApiResp::success(state.system.dns_service.flow_statuses().await)
}

#[utoipa::path(
    get,
    path = "/service/flows/{flow_id}",
    tag = "DNS Service",
    operation_id = "get_dns_flow_status",
    summary = "Get one flow's DNS runtime status",
    params(("flow_id" = u32, Path, description = "Flow ID")),
    responses(
        (status = 200, description = "Per-flow DNS runtime state", body = CommonApiResp<FlowDnsStatus>),
        (status = 404, description = "Flow not found")
    )
)]
async fn get_dns_flow_status(
    State(state): State<LandscapeApp>,
    Path(flow_id): Path<FlowId>,
) -> LandscapeApiResult<FlowDnsStatus> {
    let status = state
        .system
        .dns_service
        .flow_status(flow_id)
        .await
        .ok_or(DnsConfigError::FlowNotFound(flow_id))?;
    LandscapeApiResp::success(status)
}

#[utoipa::path(
    post,
    path = "/service",
    tag = "DNS Service",
    summary = "Start the DNS service",
    operation_id = "start_dns_service",
    responses((status = 200, description = "Success"))
)]
async fn start_dns_service(State(state): State<LandscapeApp>) -> LandscapeApiResult<()> {
    state.system.dns_service.start_dns_service().await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/service",
    tag = "DNS Service",
    summary = "Stop the DNS service",
    operation_id = "stop_dns_service",
    responses((status = 200, description = "Success"))
)]
async fn stop_dns_service(State(state): State<LandscapeApp>) -> LandscapeApiResult<()> {
    state.system.dns_service.stop().await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/service/check",
    tag = "DNS Service",
    operation_id = "check_domain",
    summary = "Inspect DNS resolution for a flow",
    description = "Returns DNS rule matching metadata together with query results. Use `apply_filter=false` to inspect the full upstream/cache result while still seeing whether the query would be filtered by rule. Use `apply_filter=true` when you want returned records to match runtime filtering behavior.",
    params(CheckDnsReq),
    responses((
        status = 200,
        description = "DNS inspection result with optional rule-filtered records",
        body = CommonApiResp<CheckChainDnsResult>
    ))
)]
async fn check_domain(
    State(state): State<LandscapeApp>,
    Query(req): Query<CheckDnsReq>,
) -> LandscapeApiResult<CheckChainDnsResult> {
    LandscapeApiResp::success(state.system.dns_service.check_domain(req).await)
}

#[utoipa::path(
    delete,
    path = "/service/cache",
    tag = "DNS Service",
    operation_id = "invalidate_domain_cache",
    summary = "Delete DNS runtime cache entry",
    description = "Deletes the DNS runtime cache entry for the selected flow, domain, and record type, then returns the latest inspection result.",
    params(CheckDnsReq),
    responses((
        status = 200,
        description = "DNS inspection result after cache deletion",
        body = CommonApiResp<CheckChainDnsResult>
    ))
)]
async fn invalidate_domain_cache(
    State(state): State<LandscapeApp>,
    Query(req): Query<CheckDnsReq>,
) -> LandscapeApiResult<CheckChainDnsResult> {
    LandscapeApiResp::success(state.system.dns_service.invalidate_domain_cache(req).await?)
}

#[utoipa::path(
    post,
    path = "/service/cache/refresh",
    tag = "DNS Service",
    operation_id = "refresh_domain_cache",
    summary = "Refresh DNS runtime cache entry from upstream",
    description = "Queries upstream for the selected flow, domain, and record type, updates the DNS runtime cache, then returns the refreshed inspection result.",
    params(CheckDnsReq),
    responses((
        status = 200,
        description = "DNS inspection result after cache refresh",
        body = CommonApiResp<CheckChainDnsResult>
    ))
)]
async fn refresh_domain_cache(
    State(state): State<LandscapeApp>,
    Query(req): Query<CheckDnsReq>,
) -> LandscapeApiResult<CheckChainDnsResult> {
    LandscapeApiResp::success(state.system.dns_service.refresh_domain_cache(req).await?)
}
