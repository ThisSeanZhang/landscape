//! Native container image HTTP API.

use axum::extract::{Path, Query, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::container::{
    ContainerImagePullReq, ContainerImageSummary, ContainerImageTask,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

pub fn get_container_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_container_images))
        .routes(routes!(pull_container_image))
        .routes(routes!(gc_container_images))
        .routes(routes!(delete_container_image))
        .routes(routes!(get_container_image_tasks))
}

#[utoipa::path(
    get,
    path = "/images",
    tag = "Container Images",
    operation_id = "list_container_images",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerImageSummary>>))
)]
async fn get_container_images(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerImageSummary>> {
    LandscapeApiResp::success(state.container_service.list_images().await?)
}

#[utoipa::path(
    post,
    path = "/images/pull",
    tag = "Container Images",
    operation_id = "pull_container_image",
    request_body = ContainerImagePullReq,
    responses((status = 200, description = "Success", body = CommonApiResp<uuid::Uuid>))
)]
async fn pull_container_image(
    State(state): State<LandscapeApp>,
    JsonBody(pull): JsonBody<ContainerImagePullReq>,
) -> LandscapeApiResult<uuid::Uuid> {
    let store = state.container_service.image_store().clone();
    let task_id = state.container_service.pull_manager.pull_img(pull, store).await?;
    LandscapeApiResp::success(task_id)
}

#[derive(Debug, serde::Deserialize)]
struct GcImagesQuery {
    #[serde(default)]
    all: bool,
}

#[utoipa::path(
    post,
    path = "/images/gc",
    tag = "Container Images",
    operation_id = "gc_container_images",
    params(("all" = Option<bool>, Query, description = "Also remove images not referenced by any container")),
    responses((status = 200, description = "Success", body = CommonApiResp<u64>))
)]
async fn gc_container_images(
    State(state): State<LandscapeApp>,
    Query(query): Query<GcImagesQuery>,
) -> LandscapeApiResult<u64> {
    let removed = state.container_service.gc_images(query.all).await?;
    LandscapeApiResp::success(removed as u64)
}

#[utoipa::path(
    delete,
    path = "/images/{id}",
    tag = "Container Images",
    operation_id = "remove_container_image",
    params(("id" = String, Path, description = "Image manifest ID or reference")),
    responses((status = 200, description = "Success"))
)]
async fn delete_container_image(
    State(state): State<LandscapeApp>,
    Path(id): Path<String>,
) -> LandscapeApiResult<()> {
    state.container_service.remove_image(&id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/images/tasks",
    tag = "Container Images",
    operation_id = "list_container_image_tasks",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerImageTask>>))
)]
async fn get_container_image_tasks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerImageTask>> {
    LandscapeApiResp::success(state.container_service.pull_manager.get_info().await)
}
