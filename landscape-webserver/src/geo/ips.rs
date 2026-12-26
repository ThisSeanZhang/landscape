use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::geo::{
    GeoConfigError, GeoError, GeoFileCacheKey, GeoIpConfig, GeoIpLookupResult, GeoIpSourceConfig,
    GeoServiceError, GeoTaskProgress, QueryGeoIpAddress, QueryGeoIpConfig, QueryGeoKey,
    RawDatState,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::{JsonBody, UploadFileForm};
use crate::{
    UPLOAD_GEO_FILE_SIZE_LIMIT, api::LandscapeApiResp, error::LandscapeApiError,
    error::LandscapeApiResult,
};

pub fn get_geo_ip_config_paths() -> OpenApiRouter<LandscapeApp> {
    let upload_router = OpenApiRouter::new()
        .routes(routes!(update_by_upload))
        .layer(DefaultBodyLimit::max(UPLOAD_GEO_FILE_SIZE_LIMIT));

    OpenApiRouter::new()
        .routes(routes!(get_geo_ips, add_geo_ip))
        .routes(routes!(add_many_geo_ips))
        .routes(routes!(get_geo_ip_rule, update_geo_ip, del_geo_ip))
        .routes(routes!(download_geo_ip_dat))
        .routes(routes!(download_geo_ip_snapshot))
        .routes(routes!(get_geo_ip_cache, refresh_geo_ip_cache))
        .routes(routes!(refresh_geo_ip_config_by_name))
        .routes(routes!(search_geo_ip_cache))
        .routes(routes!(lookup_geo_ip_address))
        .routes(routes!(get_geo_ip_cache_detail))
        .routes(routes!(get_geo_ip_tasks, cancel_geo_ip_task))
        .merge(upload_router)
}

#[utoipa::path(
    get,
    path = "/ips/tasks",
    tag = "Geo IPs",
    summary = "List active GeoIP refresh tasks",
    responses((status = 200, description = "In-flight geo ip refresh task progress", body = CommonApiResp<Vec<GeoTaskProgress>>))
)]
async fn get_geo_ip_tasks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<GeoTaskProgress>> {
    LandscapeApiResp::success(state.managed.geo_ip_service.task_progress_snapshot())
}

#[utoipa::path(
    post,
    path = "/ips/{id}/cancel",
    tag = "Geo IPs",
    summary = "Cancel a GeoIP refresh task",
    params(("id" = Uuid, Path, description = "Geo IP source config ID")),
    responses(
        (status = 200, description = "Cancel requested; false when no in-flight task", body = CommonApiResp<bool>)
    )
)]
async fn cancel_geo_ip_task(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<bool> {
    LandscapeApiResp::success(state.managed.geo_ip_service.cancel_geo_task(id))
}

#[utoipa::path(
    get,
    path = "/ips/cache/lookup",
    tag = "Geo IPs",
    summary = "Find GeoIP groups matching an IP address",
    params(("ip" = String, Query, description = "IP address to reverse lookup")),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoIpLookupResult>>))
)]
async fn lookup_geo_ip_address(
    State(state): State<LandscapeApp>,
    Query(query): Query<QueryGeoIpAddress>,
) -> LandscapeApiResult<Vec<GeoIpLookupResult>> {
    LandscapeApiResp::success(state.managed.geo_ip_service.lookup_ip(&query.ip).await?)
}

#[utoipa::path(
    get,
    path = "/ips/cache/detail",
    tag = "Geo IPs",
    summary = "Get a cached GeoIP group",
    params(
        ("name" = String, Query, description = "Geo file name"),
        ("key" = String, Query, description = "Geo cache key")
    ),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<GeoIpConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_geo_ip_cache_detail(
    State(state): State<LandscapeApp>,
    Query(key): Query<GeoFileCacheKey>,
) -> LandscapeApiResult<GeoIpConfig> {
    let result = state.managed.geo_ip_service.get_cache_value_by_key(&key).await;
    if let Some(result) = result {
        LandscapeApiResp::success(result)
    } else {
        Err(GeoError::Config(GeoConfigError::IpCacheNotFound(format!("{key:?}"))))?
    }
}

#[utoipa::path(
    get,
    path = "/ips/cache/search",
    tag = "Geo IPs",
    summary = "Search cached GeoIP groups",
    params(
        ("name" = Option<String>, Query, description = "Filter by name"),
        ("key" = Option<String>, Query, description = "Filter by key"),
        ("q" = Option<String>, Query, description = "Search source name or key, with exact key matches first"),
        ("limit" = Option<u32>, Query, description = "Maximum number of results")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoFileCacheKey>>))
)]
async fn search_geo_ip_cache(
    State(state): State<LandscapeApp>,
    Query(query): Query<QueryGeoKey>,
) -> LandscapeApiResult<Vec<GeoFileCacheKey>> {
    LandscapeApiResp::success(state.managed.geo_ip_service.search_keys(&query).await?)
}

#[utoipa::path(
    get,
    path = "/ips/cache",
    tag = "Geo IPs",
    summary = "List cached GeoIP group keys",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoFileCacheKey>>))
)]
async fn get_geo_ip_cache(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<GeoFileCacheKey>> {
    let result = state.managed.geo_ip_service.list_all_keys().await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/ips/cache",
    tag = "Geo IPs",
    summary = "Refresh the GeoIP cache",
    responses((status = 200, description = "Success"))
)]
async fn refresh_geo_ip_cache(State(state): State<LandscapeApp>) -> LandscapeApiResult<()> {
    state.managed.geo_ip_service.refresh(true).await;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/ips/{name}/refresh",
    tag = "Geo IPs",
    summary = "Refresh a GeoIP source by name",
    params(("name" = String, Path, description = "Geo IP config name")),
    responses(
        (status = 200, description = "Refresh triggered; poll /ips/tasks for progress"),
        (status = 409, description = "A refresh task is already running")
    )
)]
async fn refresh_geo_ip_config_by_name(
    State(state): State<LandscapeApp>,
    Path(name): Path<String>,
) -> LandscapeApiResult<()> {
    state.managed.geo_ip_service.refresh_one(&name).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/ips",
    tag = "Geo IPs",
    summary = "List GeoIP sources",
    params(
        ("name" = Option<String>, Query, description = "Filter by name")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoIpSourceConfig>>))
)]
async fn get_geo_ips(
    State(state): State<LandscapeApp>,
    Query(q): Query<QueryGeoIpConfig>,
) -> LandscapeApiResult<Vec<GeoIpSourceConfig>> {
    let result = state.managed.geo_ip_service.query_geo_by_name(q.name).await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/ips/{id}",
    tag = "Geo IPs",
    summary = "Get a GeoIP source",
    params(("id" = Uuid, Path, description = "Geo IP rule ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<GeoIpSourceConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_geo_ip_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<GeoIpSourceConfig> {
    LandscapeApiResp::success(state.managed.geo_ip_service.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/ips",
    tag = "Geo IPs",
    summary = "Add a GeoIP source",
    request_body = GeoIpSourceConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<GeoIpSourceConfig>))
)]
async fn add_geo_ip(
    State(state): State<LandscapeApp>,
    JsonBody(dns_rule): JsonBody<GeoIpSourceConfig>,
) -> LandscapeApiResult<GeoIpSourceConfig> {
    let result = state.managed.geo_ip_service.insert(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    put,
    path = "/ips/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "Geo IPs",
    summary = "Update a GeoIP source",
    request_body = GeoIpSourceConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<GeoIpSourceConfig>))
)]
async fn update_geo_ip(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut dns_rule): JsonBody<GeoIpSourceConfig>,
) -> LandscapeApiResult<GeoIpSourceConfig> {
    dns_rule.id = id;
    let result = state.managed.geo_ip_service.update(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/ips/batch",
    tag = "Geo IPs",
    summary = "Add GeoIP sources in bulk",
    request_body = Vec<GeoIpSourceConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_geo_ips(
    State(state): State<LandscapeApp>,
    JsonBody(rules): JsonBody<Vec<GeoIpSourceConfig>>,
) -> LandscapeApiResult<()> {
    state.managed.geo_ip_service.insert_many(rules).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/ips/{id}",
    tag = "Geo IPs",
    summary = "Delete a GeoIP source",
    params(("id" = Uuid, Path, description = "Geo IP rule ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_geo_ip(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.geo_ip_service.delete(id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/ips/{id}/dat",
    tag = "Geo IPs",
    summary = "Download the original GeoIP data file",
    params(("id" = Uuid, Path, description = "Geo IP rule ID")),
    responses(
        (status = 200, description = "Raw source file bytes (fetch stage output)", content_type = "application/octet-stream"),
        (status = 404, description = "Raw source file not found; refresh the source first")
    )
)]
async fn download_geo_ip_dat(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> Result<Response, LandscapeApiError> {
    let bytes = state.managed.geo_ip_service.get_raw_dat(id).await?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"ip-{id}.raw\""))
        .map_err(|e| GeoError::Service(GeoServiceError::raw_dat_read_failed(e)))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    Ok((headers, bytes).into_response())
}

#[utoipa::path(
    get,
    path = "/ips/{id}/snapshot",
    tag = "Geo IPs",
    summary = "Download a GeoIP snapshot",
    params(("id" = Uuid, Path, description = "Geo IP source config ID")),
    responses(
        (status = 200, description = "Transformed geo IP snapshot", content_type = "application/octet-stream"),
        (status = 404, description = "Snapshot not found; background download started"),
        (status = 409, description = "Download task already running")
    )
)]
async fn download_geo_ip_snapshot(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> Result<Response, LandscapeApiError> {
    match state.managed.geo_ip_service.get_snapshot_or_start_download(id).await? {
        RawDatState::Ready(bytes) => {
            let mut headers = HeaderMap::new();
            headers
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            let disposition =
                HeaderValue::from_str(&format!("attachment; filename=\"ip-{id}.snap\""))
                    .map_err(|e| GeoError::Service(GeoServiceError::raw_dat_read_failed(e)))?;
            headers.insert(header::CONTENT_DISPOSITION, disposition);
            Ok((headers, bytes).into_response())
        }
        RawDatState::Started => Err(GeoError::Service(GeoServiceError::RawDatNotReady))?,
        RawDatState::Running => Err(GeoError::Service(GeoServiceError::RawDatDownloadRunning))?,
    }
}

#[utoipa::path(
    post,
    path = "/ips/{name}/update_by_upload",
    tag = "Geo IPs",
    summary = "Upload data for a GeoIP source",
    operation_id = "update_geo_ip_by_upload",
    params(("name" = String, Path, description = "Geo IP config name")),
    request_body(content = inline(UploadFileForm), content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "Upload accepted; poll /ips/tasks for progress"),
        (status = 409, description = "A task is already running for this source")
    )
)]
async fn update_by_upload(
    State(state): State<LandscapeApp>,
    Path(name): Path<String>,
    mut multipart: Multipart,
) -> LandscapeApiResult<()> {
    tracing::info!("Got upload request for: {}", name);

    let file = multipart.next_field().await;
    let Ok(Some(field)) = file else {
        return Err(GeoError::Config(GeoConfigError::IpFileNotFound))?;
    };

    let Ok(bytes) = field.bytes().await else {
        return Err(GeoError::Config(GeoConfigError::IpFileReadError))?;
    };

    state.managed.geo_ip_service.update_geo_config_by_bytes(name, bytes).await?;

    LandscapeApiResp::success(())
}
