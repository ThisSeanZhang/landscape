use axum::extract::{Query, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::service::ServiceStatus;
use landscape_common::system::metric::connect::{
    ConnectGlobalStats, ConnectHistoryQueryParams, ConnectHistoryResponse, ConnectMetricPoint,
    ConnectRealtimeStatus, GetConnectGlobalStatsParams, IfaceRealtimeStat, IpHistoryStat,
    IpRealtimeStat, MetricChartRequest,
};
use landscape_common::system::metric::dns::{
    DnsHistoryQueryParams, DnsHistoryResponse, DnsLightweightSummaryResponse, DnsLiveDashboard,
    DnsLiveQuery, DnsSummaryQueryParams, DnsSummaryResponse,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

use crate::LandscapeApp;

pub fn get_metric_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_metric_status))
        .routes(routes!(get_connects_info))
        .routes(routes!(get_connect_metric_info))
        .routes(routes!(get_connect_history))
        .routes(routes!(get_connect_global_stats))
        .routes(routes!(get_iface_stats))
        .routes(routes!(get_src_ip_stats))
        .routes(routes!(get_dst_ip_stats))
        .routes(routes!(get_history_src_ip_stats))
        .routes(routes!(get_history_dst_ip_stats))
        .routes(routes!(get_dns_live_dashboard))
        .routes(routes!(get_dns_history))
        .routes(routes!(get_dns_summary))
        .routes(routes!(get_dns_lightweight_summary))
}

#[utoipa::path(
    get,
    path = "/connections/iface_stats",
    tag = "Metric",
    summary = "Get traffic statistics by interface",
    operation_id = "get_iface_stats",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<IfaceRealtimeStat>>))
)]
async fn get_iface_stats(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<IfaceRealtimeStat>> {
    let data = state.system.metric_service.get_realtime_iface_stats().await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/status",
    tag = "Metric",
    summary = "Get metrics service status",
    operation_id = "get_metric_status",
    responses((status = 200, description = "Success", body = CommonApiResp<ServiceStatus>))
)]
async fn get_metric_status(State(state): State<LandscapeApp>) -> LandscapeApiResult<ServiceStatus> {
    let status = state.system.metric_service.status();
    LandscapeApiResp::success(status)
}

#[utoipa::path(
    get,
    path = "/connections",
    tag = "Metric",
    summary = "List live connections",
    operation_id = "get_connects_info",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ConnectRealtimeStatus>>))
)]
async fn get_connects_info(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ConnectRealtimeStatus>> {
    let data = state.system.metric_service.connect_infos().await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    post,
    path = "/connections/chart",
    tag = "Metric",
    summary = "Get chart data for a connection",
    operation_id = "get_connect_metric_info",
    request_body = MetricChartRequest,
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ConnectMetricPoint>>))
)]
async fn get_connect_metric_info(
    State(state): State<LandscapeApp>,
    JsonBody(req): JsonBody<MetricChartRequest>,
) -> LandscapeApiResult<Vec<ConnectMetricPoint>> {
    let resolution = req.resolution.unwrap_or_default();
    let data = state.system.metric_service.query_metric_by_key(req.key, resolution).await?;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/connections/history",
    tag = "Metric",
    summary = "Search connection history",
    operation_id = "get_connect_history",
    params(ConnectHistoryQueryParams),
    responses((status = 200, description = "Success", body = CommonApiResp<ConnectHistoryResponse>))
)]
async fn get_connect_history(
    State(state): State<LandscapeApp>,
    Query(params): Query<ConnectHistoryQueryParams>,
) -> LandscapeApiResult<ConnectHistoryResponse> {
    let data = state.system.metric_service.history_summaries_complex(params).await?;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/connections/global_stats",
    tag = "Metric",
    summary = "Get aggregate connection statistics",
    operation_id = "get_connect_global_stats",
    params(GetConnectGlobalStatsParams),
    responses((status = 200, description = "Success", body = CommonApiResp<ConnectGlobalStats>))
)]
async fn get_connect_global_stats(
    State(state): State<LandscapeApp>,
    Query(params): Query<GetConnectGlobalStatsParams>,
) -> LandscapeApiResult<ConnectGlobalStats> {
    let data =
        state.system.metric_service.get_global_stats(params.force_refresh.unwrap_or(false)).await?;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/connections/src_ip_stats",
    tag = "Metric",
    summary = "Get live traffic by source IP",
    operation_id = "get_src_ip_stats",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<IpRealtimeStat>>))
)]
async fn get_src_ip_stats(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<IpRealtimeStat>> {
    let data = state.system.metric_service.get_realtime_ip_stats(true).await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/connections/dst_ip_stats",
    tag = "Metric",
    summary = "Get live traffic by destination IP",
    operation_id = "get_dst_ip_stats",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<IpRealtimeStat>>))
)]
async fn get_dst_ip_stats(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<IpRealtimeStat>> {
    let data = state.system.metric_service.get_realtime_ip_stats(false).await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/connections/history/src_ip_stats",
    tag = "Metric",
    summary = "Get historical traffic by source IP",
    operation_id = "get_history_src_ip_stats",
    params(ConnectHistoryQueryParams),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<IpHistoryStat>>))
)]
async fn get_history_src_ip_stats(
    State(state): State<LandscapeApp>,
    Query(params): Query<ConnectHistoryQueryParams>,
) -> LandscapeApiResult<Vec<IpHistoryStat>> {
    let data = state.system.metric_service.history_src_ip_stats(params).await?;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/connections/history/dst_ip_stats",
    tag = "Metric",
    summary = "Get historical traffic by destination IP",
    operation_id = "get_history_dst_ip_stats",
    params(ConnectHistoryQueryParams),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<IpHistoryStat>>))
)]
async fn get_history_dst_ip_stats(
    State(state): State<LandscapeApp>,
    Query(params): Query<ConnectHistoryQueryParams>,
) -> LandscapeApiResult<Vec<IpHistoryStat>> {
    let data = state.system.metric_service.history_dst_ip_stats(params).await?;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/dns/history",
    tag = "Metric",
    summary = "Search DNS query history",
    operation_id = "get_dns_history",
    params(DnsHistoryQueryParams),
    responses((status = 200, description = "Success", body = CommonApiResp<DnsHistoryResponse>))
)]
async fn get_dns_history(
    State(state): State<LandscapeApp>,
    Query(params): Query<DnsHistoryQueryParams>,
) -> LandscapeApiResult<DnsHistoryResponse> {
    let data = state.system.metric_service.query_dns_history(params).await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/dns/summary",
    tag = "Metric",
    summary = "Get DNS query statistics",
    operation_id = "get_dns_summary",
    params(DnsSummaryQueryParams),
    responses((status = 200, description = "Success", body = CommonApiResp<DnsSummaryResponse>))
)]
async fn get_dns_summary(
    State(state): State<LandscapeApp>,
    Query(params): Query<DnsSummaryQueryParams>,
) -> LandscapeApiResult<DnsSummaryResponse> {
    let data = state.system.metric_service.get_dns_summary(params).await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get,
    path = "/dns/summary/lightweight",
    tag = "Metric",
    summary = "Get a lightweight DNS summary",
    operation_id = "get_dns_lightweight_summary",
    params(DnsSummaryQueryParams),
    responses((status = 200, description = "Success", body = CommonApiResp<DnsLightweightSummaryResponse>))
)]
async fn get_dns_lightweight_summary(
    State(state): State<LandscapeApp>,
    Query(params): Query<DnsSummaryQueryParams>,
) -> LandscapeApiResult<DnsLightweightSummaryResponse> {
    let data = state.system.metric_service.get_dns_lightweight_summary(params).await;
    LandscapeApiResp::success(data)
}

#[utoipa::path(
    get, path = "/dns/live", tag = "Metric", operation_id = "get_dns_live_dashboard",
    summary = "Get live DNS dashboard metrics",
    params(DnsLiveQuery),
    responses((status = 200, description = "Recent in-memory DNS metrics", body = CommonApiResp<DnsLiveDashboard>))
)]
async fn get_dns_live_dashboard(
    State(state): State<LandscapeApp>,
    Query(params): Query<DnsLiveQuery>,
) -> LandscapeApiResult<DnsLiveDashboard> {
    LandscapeApiResp::success(state.system.metric_service.get_dns_live_dashboard(params.flow_id))
}
