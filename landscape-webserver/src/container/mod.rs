//! Native container, container network, and container image HTTP API.

use axum::extract::{Path, Query, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::store::WriteMode;
use landscape_common::system::container::{
    Container, ContainerDetail, ContainerImagePullReq, ContainerImageSummary, ContainerImageTask,
    ContainerInspect, ContainerLogsResp, ContainerNetwork, ContainerRuntimeState,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::LandscapeApp;
use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

pub fn get_container_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        // Containers
        .routes(routes!(list_containers, create_container))
        .routes(routes!(get_container, update_container, delete_container))
        .routes(routes!(start_container))
        .routes(routes!(stop_container))
        .routes(routes!(restart_container))
        .routes(routes!(get_container_logs))
        .routes(routes!(inspect_container))
        // Container networks
        .routes(routes!(list_container_networks, create_container_network))
        .routes(routes!(get_container_network, update_container_network, delete_container_network))
        // Container images
        .routes(routes!(get_container_images))
        .routes(routes!(pull_container_image))
        .routes(routes!(gc_container_images))
        .routes(routes!(delete_container_image))
        .routes(routes!(get_container_image_tasks))
}

// ============================================================================
// Containers
// ============================================================================

#[utoipa::path(
    get,
    path = "/containers",
    tag = "Container",
    summary = "List native containers",
    operation_id = "list_containers",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerDetail>>))
)]
async fn list_containers(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerDetail>> {
    LandscapeApiResp::success(state.container_service.list_containers().await?)
}

#[utoipa::path(
    post,
    path = "/containers",
    tag = "Container",
    summary = "Create a native container",
    request_body = Container,
    responses((status = 200, description = "Success", body = CommonApiResp<Container>))
)]
async fn create_container(
    State(state): State<LandscapeApp>,
    JsonBody(container): JsonBody<Container>,
) -> LandscapeApiResult<Container> {
    let saved = state.container_service.write_container(WriteMode::Insert, container).await?;
    LandscapeApiResp::success(saved)
}

#[utoipa::path(
    put,
    path = "/containers/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "Container",
    summary = "Update a native container",
    request_body = Container,
    responses((status = 200, description = "Success", body = CommonApiResp<Container>))
)]
async fn update_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut container): JsonBody<Container>,
) -> LandscapeApiResult<Container> {
    container.id = id;
    let saved = state.container_service.write_container(WriteMode::Update, container).await?;
    LandscapeApiResp::success(saved)
}

#[utoipa::path(
    get,
    path = "/containers/{id}",
    tag = "Container",
    summary = "Get a native container",
    operation_id = "get_container",
    params(("id" = Uuid, Path, description = "Container ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerDetail>))
)]
async fn get_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<ContainerDetail> {
    LandscapeApiResp::success(state.container_service.get_container(id).await?)
}

#[derive(Debug, serde::Deserialize)]
struct DeleteContainerQuery {
    #[serde(default)]
    force: bool,
}

#[utoipa::path(
    delete,
    path = "/containers/{id}",
    tag = "Container",
    summary = "Delete a native container",
    operation_id = "delete_container",
    params(
        ("id" = Uuid, Path, description = "Container ID"),
        ("force" = Option<bool>, Query, description = "Force stop and remove if still active")
    ),
    responses((status = 200, description = "Success"))
)]
async fn delete_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(query): Query<DeleteContainerQuery>,
) -> LandscapeApiResult<()> {
    state.container_service.delete_container(id, query.force).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/containers/{id}/start",
    tag = "Container",
    summary = "Start a native container",
    operation_id = "start_native_container",
    params(("id" = Uuid, Path, description = "Container ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerRuntimeState>))
)]
async fn start_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<ContainerRuntimeState> {
    let runtime = state.container_service.start_container(id).await?;
    LandscapeApiResp::success(runtime)
}

#[utoipa::path(
    post,
    path = "/containers/{id}/stop",
    tag = "Container",
    summary = "Stop a native container",
    operation_id = "stop_native_container",
    params(("id" = Uuid, Path, description = "Container ID")),
    responses((status = 200, description = "Success"))
)]
async fn stop_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<()> {
    state.container_service.stop_container(id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/containers/{id}/restart",
    tag = "Container",
    summary = "Restart a native container",
    operation_id = "restart_container",
    params(("id" = Uuid, Path, description = "Container ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerRuntimeState>))
)]
async fn restart_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<ContainerRuntimeState> {
    let runtime = state.container_service.restart_container(id).await?;
    LandscapeApiResp::success(runtime)
}

#[derive(Debug, serde::Deserialize)]
struct ContainerLogsQuery {
    tail_bytes: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/containers/{id}/logs",
    tag = "Container",
    summary = "Read native container logs",
    operation_id = "get_container_logs",
    params(
        ("id" = Uuid, Path, description = "Container ID"),
        ("tail_bytes" = Option<usize>, Query, description = "Maximum trailing bytes to return (default 256 KiB, max 2 MiB)")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerLogsResp>))
)]
async fn get_container_logs(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(query): Query<ContainerLogsQuery>,
) -> LandscapeApiResult<ContainerLogsResp> {
    let logs = state.container_service.container_logs(id, query.tail_bytes).await?;
    LandscapeApiResp::success(ContainerLogsResp { logs })
}

#[utoipa::path(
    get,
    path = "/containers/{id}/inspect",
    tag = "Container",
    summary = "Inspect a native container at runtime",
    operation_id = "inspect_container",
    params(("id" = Uuid, Path, description = "Container ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerInspect>))
)]
async fn inspect_container(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<ContainerInspect> {
    LandscapeApiResp::success(state.container_service.inspect_container(id).await?)
}

// ============================================================================
// Container Networks
// ============================================================================

#[utoipa::path(
    get,
    path = "/networks",
    tag = "Container",
    summary = "List native container networks",
    operation_id = "list_container_networks",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerNetwork>>))
)]
async fn list_container_networks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerNetwork>> {
    LandscapeApiResp::success(state.container_service.list_networks().await?)
}

#[utoipa::path(
    post,
    path = "/networks",
    tag = "Container",
    summary = "Create a native container network",
    request_body = ContainerNetwork,
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerNetwork>))
)]
async fn create_container_network(
    State(state): State<LandscapeApp>,
    JsonBody(network): JsonBody<ContainerNetwork>,
) -> LandscapeApiResult<ContainerNetwork> {
    let change = state.container_service.write_network(WriteMode::Insert, network).await?;
    state.sync_container_network_lan(change.old.as_ref(), Some(&change.new)).await;
    LandscapeApiResp::success(change.new)
}

#[utoipa::path(
    put,
    path = "/networks/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "Container",
    summary = "Update a native container network",
    request_body = ContainerNetwork,
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerNetwork>))
)]
async fn update_container_network(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut network): JsonBody<ContainerNetwork>,
) -> LandscapeApiResult<ContainerNetwork> {
    network.id = id;
    let change = state.container_service.write_network(WriteMode::Update, network).await?;
    state.sync_container_network_lan(change.old.as_ref(), Some(&change.new)).await;
    LandscapeApiResp::success(change.new)
}

#[utoipa::path(
    get,
    path = "/networks/{id}",
    tag = "Container",
    summary = "Get a native container network",
    operation_id = "get_container_network",
    params(("id" = Uuid, Path, description = "Container network ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerNetwork>))
)]
async fn get_container_network(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<ContainerNetwork> {
    LandscapeApiResp::success(state.container_service.get_network(id).await?)
}

#[utoipa::path(
    delete,
    path = "/networks/{id}",
    tag = "Container",
    summary = "Delete a native container network",
    operation_id = "delete_container_network",
    params(("id" = Uuid, Path, description = "Container network ID")),
    responses((status = 200, description = "Success"))
)]
async fn delete_container_network(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<()> {
    let deleted = state.container_service.delete_network(id).await?;
    state.sync_container_network_lan(Some(&deleted), None).await;
    LandscapeApiResp::success(())
}

// ============================================================================
// Container Images
// ============================================================================

#[utoipa::path(
    get,
    path = "/images",
    tag = "Container Images",
    summary = "List local container images",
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
    summary = "Pull a container image",
    operation_id = "pull_container_image",
    request_body = ContainerImagePullReq,
    responses((status = 200, description = "Success", body = CommonApiResp<Uuid>))
)]
async fn pull_container_image(
    State(state): State<LandscapeApp>,
    JsonBody(pull): JsonBody<ContainerImagePullReq>,
) -> LandscapeApiResult<Uuid> {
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
    summary = "Clean up unused container image data",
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
    summary = "Remove a local container image",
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
    summary = "List container image tasks",
    operation_id = "list_container_image_tasks",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerImageTask>>))
)]
async fn get_container_image_tasks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerImageTask>> {
    LandscapeApiResp::success(state.container_service.pull_manager.get_info().await)
}
