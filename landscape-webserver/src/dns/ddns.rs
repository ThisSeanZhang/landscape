use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::store::WriteMode;
use landscape_common::domain::ddns::{DdnsJobRuntime, DdnsTaskProgress};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

use landscape_common::domain::ddns::api::ApiDdnsJob;

pub fn get_ddns_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_ddns_jobs))
        .routes(routes!(list_ddns_job_status))
        .routes(routes!(list_ddns_tasks))
        .routes(routes!(create_ddns_job))
        .routes(routes!(trigger_ddns_job_sync))
        .routes(routes!(cancel_ddns_job_sync))
        .routes(routes!(get_ddns_job))
        .routes(routes!(update_ddns_job))
        .routes(routes!(delete_ddns_job))
}

#[utoipa::path(
    get,
    path = "/ddns",
    tag = "DDNS",
    summary = "List DDNS jobs",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ApiDdnsJob>>))
)]
async fn list_ddns_jobs(State(app): State<LandscapeApp>) -> LandscapeApiResult<Vec<ApiDdnsJob>> {
    LandscapeApiResp::success(
        app.managed.ddns_service.list().await?.into_iter().map(Into::into).collect(),
    )
}

#[utoipa::path(
    get,
    path = "/ddns/status",
    tag = "DDNS",
    summary = "List DDNS job statuses",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DdnsJobRuntime>>))
)]
async fn list_ddns_job_status(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DdnsJobRuntime>> {
    LandscapeApiResp::success(
        app.managed.ddns_service.get_runtime_statuses().await.into_values().collect(),
    )
}

#[utoipa::path(
    get,
    path = "/ddns/{id}",
    tag = "DDNS",
    summary = "Get a DDNS job",
    params(("id" = Uuid, Path, description = "DDNS job ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ApiDdnsJob>>))
)]
async fn get_ddns_job(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<Option<ApiDdnsJob>> {
    LandscapeApiResp::success(app.managed.ddns_service.find_by_id(id).await?.map(Into::into))
}

#[utoipa::path(
    post,
    path = "/ddns",
    tag = "DDNS",
    summary = "Create a DDNS job",
    request_body = ApiDdnsJob,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<ApiDdnsJob>),
        (status = 409, description = "A task is already running for this job; cancel it first")
    )
)]
async fn create_ddns_job(
    State(app): State<LandscapeApp>,
    JsonBody(payload): JsonBody<ApiDdnsJob>,
) -> LandscapeApiResult<ApiDdnsJob> {
    LandscapeApiResp::success(
        app.managed.ddns_service.write_job(WriteMode::Insert, payload.into()).await?.into(),
    )
}

#[utoipa::path(
    get,
    path = "/ddns/tasks",
    tag = "DDNS",
    summary = "List DDNS synchronization tasks",
    responses((status = 200, description = "In-flight DDNS sync task progress", body = CommonApiResp<Vec<DdnsTaskProgress>>))
)]
async fn list_ddns_tasks(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DdnsTaskProgress>> {
    LandscapeApiResp::success(app.managed.ddns_service.task_progress_snapshot())
}

#[utoipa::path(
    post,
    path = "/ddns/{id}/sync",
    tag = "DDNS",
    summary = "Run a DDNS synchronization now",
    params(("id" = Uuid, Path, description = "DDNS job ID")),
    responses(
        (status = 200, description = "Sync triggered; poll /ddns/tasks for progress", body = CommonApiResp<DdnsJobRuntime>),
        (status = 404, description = "Job not found"),
        (status = 409, description = "Sync task is already running")
    )
)]
async fn trigger_ddns_job_sync(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DdnsJobRuntime> {
    LandscapeApiResp::success(app.managed.ddns_service.sync_job_now(id).await?)
}

#[utoipa::path(
    post,
    path = "/ddns/{id}/cancel",
    tag = "DDNS",
    summary = "Cancel a DDNS synchronization",
    params(("id" = Uuid, Path, description = "DDNS job ID")),
    responses(
        (status = 200, description = "Cancel requested", body = CommonApiResp<DdnsJobRuntime>),
        (status = 404, description = "Job not found")
    )
)]
async fn cancel_ddns_job_sync(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DdnsJobRuntime> {
    LandscapeApiResp::success(app.managed.ddns_service.cancel_job_sync(id).await?)
}

#[utoipa::path(
    put,
    path = "/ddns/{id}",
    tag = "DDNS",
    summary = "Update a DDNS job",
    params(("id" = Uuid, Path, description = "DDNS job ID")),
    request_body = ApiDdnsJob,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<ApiDdnsJob>),
        (status = 409, description = "A task is already running for this job; cancel it first")
    )
)]
async fn update_ddns_job(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(mut payload): JsonBody<ApiDdnsJob>,
) -> LandscapeApiResult<ApiDdnsJob> {
    payload.id = id;
    LandscapeApiResp::success(
        app.managed.ddns_service.write_job(WriteMode::Update, payload.into()).await?.into(),
    )
}

#[utoipa::path(
    delete,
    path = "/ddns/{id}",
    tag = "DDNS",
    summary = "Delete a DDNS job",
    params(("id" = Uuid, Path, description = "DDNS job ID")),
    responses(
        (status = 200, description = "Success"),
        (status = 409, description = "A task is already running for this job; cancel it first")
    )
)]
async fn delete_ddns_job(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    app.managed.ddns_service.checked_delete(id).await?;
    LandscapeApiResp::success(())
}
