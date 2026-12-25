use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::geo::{
    GeoConfigError, GeoDomainConfig, GeoError, GeoFileCacheKey, GeoServiceError,
    GeoSiteLookupResult, GeoSiteSourceConfig, GeoTaskProgress, QueryGeoDomainConfig, QueryGeoKey,
    QueryGeoSiteDomain, RawDatState,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::{JsonBody, UploadFileForm};
use crate::{
    UPLOAD_GEO_FILE_SIZE_LIMIT, api::LandscapeApiResp, error::LandscapeApiError,
    error::LandscapeApiResult,
};

pub fn get_geo_site_config_paths() -> OpenApiRouter<LandscapeApp> {
    let upload_router = OpenApiRouter::new()
        .routes(routes!(update_by_upload))
        .layer(DefaultBodyLimit::max(UPLOAD_GEO_FILE_SIZE_LIMIT));

    OpenApiRouter::new()
        .routes(routes!(get_geo_sites, add_geo_site))
        .routes(routes!(add_many_geo_sites))
        .routes(routes!(get_geo_rule, update_geo_site, del_geo_site))
        .routes(routes!(download_geo_site_dat))
        .routes(routes!(download_geo_site_snapshot))
        .routes(routes!(get_geo_site_cache, refresh_geo_site_cache))
        .routes(routes!(refresh_geo_site_config_by_name))
        .routes(routes!(search_geo_site_cache))
        .routes(routes!(lookup_geo_site_domain))
        .routes(routes!(get_geo_site_cache_detail))
        .routes(routes!(get_geo_site_attributes))
        .routes(routes!(get_geo_site_tasks, cancel_geo_site_task))
        .merge(upload_router)
}

#[utoipa::path(
    get,
    path = "/sites/tasks",
    tag = "Geo Sites",
    summary = "List active GeoSite refresh tasks",
    responses((status = 200, description = "In-flight geo site refresh task progress", body = CommonApiResp<Vec<GeoTaskProgress>>))
)]
async fn get_geo_site_tasks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<GeoTaskProgress>> {
    LandscapeApiResp::success(state.managed.geo_site_service.task_progress_snapshot())
}

#[utoipa::path(
    post,
    path = "/sites/{id}/cancel",
    tag = "Geo Sites",
    summary = "Cancel a GeoSite refresh task",
    params(("id" = Uuid, Path, description = "Geo site source config ID")),
    responses(
        (status = 200, description = "Cancel requested; false when no in-flight task", body = CommonApiResp<bool>)
    )
)]
async fn cancel_geo_site_task(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<bool> {
    LandscapeApiResp::success(state.managed.geo_site_service.cancel_geo_task(id))
}

#[utoipa::path(
    get,
    path = "/sites/cache/lookup",
    tag = "Geo Sites",
    summary = "Find GeoSite groups matching a domain",
    params(("domain" = String, Query, description = "Domain to reverse lookup")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<Vec<GeoSiteLookupResult>>),
        (status = 400, description = "Invalid domain")
    )
)]
async fn lookup_geo_site_domain(
    State(state): State<LandscapeApp>,
    Query(query): Query<QueryGeoSiteDomain>,
) -> LandscapeApiResult<Vec<GeoSiteLookupResult>> {
    LandscapeApiResp::success(state.managed.geo_site_service.lookup_domain(&query.domain).await?)
}

#[utoipa::path(
    get,
    path = "/sites/cache/detail",
    tag = "Geo Sites",
    summary = "Get a cached GeoSite group",
    params(
        ("name" = String, Query, description = "Geo file name"),
        ("key" = String, Query, description = "Geo cache key")
    ),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<GeoDomainConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_geo_site_cache_detail(
    State(state): State<LandscapeApp>,
    Query(key): Query<GeoFileCacheKey>,
) -> LandscapeApiResult<GeoDomainConfig> {
    let result = state.managed.geo_site_service.get_cache_value_by_key(&key).await;
    if let Some(result) = result {
        LandscapeApiResp::success(result)
    } else {
        Err(GeoError::Config(GeoConfigError::SiteCacheNotFound(format!("{key:?}"))))?
    }
}

#[utoipa::path(
    get,
    path = "/sites/cache/attributes",
    tag = "Geo Sites",
    summary = "List GeoSite attributes",
    params(
        ("name" = String, Query, description = "Geo file name"),
        ("key" = String, Query, description = "Geo cache key")
    ),
    responses((status = 200, description = "Distinct attribute names", body = CommonApiResp<Vec<String>>))
)]
async fn get_geo_site_attributes(
    State(state): State<LandscapeApp>,
    Query(key): Query<GeoFileCacheKey>,
) -> LandscapeApiResult<Vec<String>> {
    LandscapeApiResp::success(state.managed.geo_site_service.list_attributes(&key).await?)
}

#[utoipa::path(
    get,
    path = "/sites/cache/search",
    tag = "Geo Sites",
    summary = "Search cached GeoSite groups",
    params(
        ("name" = Option<String>, Query, description = "Filter by name"),
        ("key" = Option<String>, Query, description = "Filter by key"),
        ("q" = Option<String>, Query, description = "Search source name or key, with exact key matches first"),
        ("limit" = Option<u32>, Query, description = "Maximum number of results")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoFileCacheKey>>))
)]
async fn search_geo_site_cache(
    State(state): State<LandscapeApp>,
    Query(query): Query<QueryGeoKey>,
) -> LandscapeApiResult<Vec<GeoFileCacheKey>> {
    LandscapeApiResp::success(state.managed.geo_site_service.search_keys(&query).await?)
}

#[utoipa::path(
    get,
    path = "/sites/cache",
    tag = "Geo Sites",
    summary = "List cached GeoSite group keys",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoFileCacheKey>>))
)]
async fn get_geo_site_cache(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<GeoFileCacheKey>> {
    let result = state.managed.geo_site_service.list_all_keys().await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/sites/cache",
    tag = "Geo Sites",
    summary = "Refresh the GeoSite cache",
    responses((status = 200, description = "Success"))
)]
async fn refresh_geo_site_cache(State(state): State<LandscapeApp>) -> LandscapeApiResult<()> {
    state.managed.geo_site_service.refresh(true).await;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/sites",
    tag = "Geo Sites",
    summary = "List GeoSite sources",
    params(
        ("name" = Option<String>, Query, description = "Filter by name")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<GeoSiteSourceConfig>>))
)]
async fn get_geo_sites(
    State(state): State<LandscapeApp>,
    Query(q): Query<QueryGeoDomainConfig>,
) -> LandscapeApiResult<Vec<GeoSiteSourceConfig>> {
    let result = state.managed.geo_site_service.query_geo_by_name(q.name).await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/sites/{id}",
    tag = "Geo Sites",
    summary = "Get a GeoSite source",
    params(("id" = Uuid, Path, description = "Geo site rule ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<GeoSiteSourceConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_geo_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<GeoSiteSourceConfig> {
    LandscapeApiResp::success(state.managed.geo_site_service.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/sites",
    tag = "Geo Sites",
    summary = "Add a GeoSite source",
    request_body = GeoSiteSourceConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<GeoSiteSourceConfig>))
)]
async fn add_geo_site(
    State(state): State<LandscapeApp>,
    JsonBody(dns_rule): JsonBody<GeoSiteSourceConfig>,
) -> LandscapeApiResult<GeoSiteSourceConfig> {
    let result = state.managed.geo_site_service.insert(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    put,
    path = "/sites/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "Geo Sites",
    summary = "Update a GeoSite source",
    request_body = GeoSiteSourceConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<GeoSiteSourceConfig>))
)]
async fn update_geo_site(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut dns_rule): JsonBody<GeoSiteSourceConfig>,
) -> LandscapeApiResult<GeoSiteSourceConfig> {
    dns_rule.id = id;
    let result = state.managed.geo_site_service.update(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/sites/batch",
    tag = "Geo Sites",
    summary = "Add GeoSite sources in bulk",
    request_body = Vec<GeoSiteSourceConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_geo_sites(
    State(state): State<LandscapeApp>,
    JsonBody(rules): JsonBody<Vec<GeoSiteSourceConfig>>,
) -> LandscapeApiResult<()> {
    state.managed.geo_site_service.insert_many(rules).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/sites/{id}",
    tag = "Geo Sites",
    summary = "Delete a GeoSite source",
    params(("id" = Uuid, Path, description = "Geo site rule ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_geo_site(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.geo_site_service.delete(id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/sites/{id}/dat",
    tag = "Geo Sites",
    summary = "Download the original GeoSite data file",
    params(("id" = Uuid, Path, description = "Geo site rule ID")),
    responses(
        (status = 200, description = "Raw source file bytes (fetch stage output)", content_type = "application/octet-stream"),
        (status = 404, description = "Raw source file not found; refresh the source first")
    )
)]
async fn download_geo_site_dat(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> Result<Response, LandscapeApiError> {
    let bytes = state.managed.geo_site_service.get_raw_dat(id).await?;
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"site-{id}.raw\""))
        .map_err(|e| GeoError::Service(GeoServiceError::raw_dat_read_failed(e)))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    Ok((headers, bytes).into_response())
}

#[utoipa::path(
    get,
    path = "/sites/{id}/snapshot",
    tag = "Geo Sites",
    summary = "Download a GeoSite snapshot",
    params(("id" = Uuid, Path, description = "Geo site source config ID")),
    responses(
        (status = 200, description = "Transformed geo site snapshot", content_type = "application/octet-stream"),
        (status = 404, description = "Snapshot not found; background download started"),
        (status = 409, description = "Download task already running")
    )
)]
async fn download_geo_site_snapshot(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> Result<Response, LandscapeApiError> {
    match state.managed.geo_site_service.get_snapshot_or_start_download(id).await? {
        RawDatState::Ready(bytes) => {
            let mut headers = HeaderMap::new();
            headers
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            let disposition =
                HeaderValue::from_str(&format!("attachment; filename=\"site-{id}.snap\""))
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
    path = "/sites/{name}/update_by_upload",
    tag = "Geo Sites",
    summary = "Upload data for a GeoSite source",
    operation_id = "update_geo_site_by_upload",
    params(("name" = String, Path, description = "Geo site config name")),
    request_body(content = inline(UploadFileForm), content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "Upload accepted; poll /sites/tasks for progress"),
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
        return Err(GeoError::Config(GeoConfigError::SiteFileNotFound))?;
    };

    let Ok(bytes) = field.bytes().await else {
        return Err(GeoError::Config(GeoConfigError::SiteFileReadError))?;
    };

    state.managed.geo_site_service.update_geo_config_by_bytes(name, bytes).await?;

    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/sites/{name}/refresh",
    tag = "Geo Sites",
    summary = "Refresh a GeoSite source by name",
    params(("name" = String, Path, description = "Geo site config name")),
    responses(
        (status = 200, description = "Refresh triggered; poll /sites/tasks for progress"),
        (status = 409, description = "A refresh task is already running")
    )
)]
async fn refresh_geo_site_config_by_name(
    State(state): State<LandscapeApp>,
    Path(name): Path<String>,
) -> LandscapeApiResult<()> {
    state.managed.geo_site_service.refresh_one(&name).await?;
    LandscapeApiResp::success(())
}
