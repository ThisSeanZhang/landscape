//! Native container, container network, and container image HTTP API.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{HeaderValue, header};
use axum::response::Response;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::store::WriteMode;
use landscape_common::system::container::{
    Container, ContainerApiError, ContainerDetail, ContainerFileListResp, ContainerFilePreviewResp,
    ContainerImagePullReq, ContainerImageSummary, ContainerImageTask, ContainerInspect,
    ContainerLogsResp, ContainerNetwork, ContainerRegistry, ContainerRuntimeState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::LandscapeApp;
use crate::api::{JsonBody, LandscapeApiResp, UploadFileForm};
use crate::error::LandscapeApiResult;

/// Maximum uploaded container image tar archive size (512 MiB).
const UPLOAD_CONTAINER_IMAGE_SIZE_LIMIT: usize = 512 * 1024 * 1024;

pub fn get_container_paths() -> OpenApiRouter<LandscapeApp> {
    let import_router = OpenApiRouter::new()
        .routes(routes!(import_container_image))
        .layer(DefaultBodyLimit::max(UPLOAD_CONTAINER_IMAGE_SIZE_LIMIT));

    OpenApiRouter::new()
        // Containers
        .routes(routes!(list_containers, create_container))
        .routes(routes!(get_container, update_container, delete_container))
        .routes(routes!(start_container))
        .routes(routes!(stop_container))
        .routes(routes!(restart_container))
        .routes(routes!(reset_container_rootfs))
        .routes(routes!(get_container_logs))
        .routes(routes!(inspect_container))
        .routes(routes!(list_container_files))
        .routes(routes!(preview_container_file))
        .routes(routes!(download_container_file))
        // Container networks
        .routes(routes!(list_container_networks, create_container_network))
        .routes(routes!(get_container_network, update_container_network, delete_container_network))
        // Container registries
        .routes(routes!(list_container_registries, create_container_registry))
        .routes(routes!(
            get_container_registry,
            update_container_registry,
            delete_container_registry
        ))
        // Container images
        .routes(routes!(get_container_images))
        .routes(routes!(pull_container_image))
        .routes(routes!(gc_container_images))
        .routes(routes!(delete_container_image))
        .routes(routes!(get_container_image_tasks))
        .routes(routes!(cancel_container_image_task))
        .merge(import_router)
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
struct ResetRootfsQuery {
    #[serde(default)]
    restart: bool,
}

#[utoipa::path(
    post,
    path = "/containers/{id}/reset-rootfs",
    tag = "Container",
    summary = "Reset a native container's writable layer",
    operation_id = "reset_container_rootfs",
    params(
        ("id" = Uuid, Path, description = "Container ID"),
        ("restart" = Option<bool>, Query, description = "Start the container again after wiping its writable layer")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerRuntimeState>))
)]
async fn reset_container_rootfs(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(query): Query<ResetRootfsQuery>,
) -> LandscapeApiResult<ContainerRuntimeState> {
    let runtime = state.container_service.reset_container_rootfs(id, query.restart).await?;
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

#[derive(Debug, serde::Deserialize)]
struct ContainerFilesQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    changes_only: bool,
}

#[utoipa::path(
    get,
    path = "/containers/{id}/files",
    tag = "Container",
    summary = "List files in a native container directory",
    operation_id = "list_container_files",
    params(
        ("id" = Uuid, Path, description = "Container ID"),
        ("path" = Option<String>, Query, description = "Container directory path (defaults to '/')"),
        ("changes_only" = Option<bool>, Query, description = "Show only entries modified/deleted in the container writable layer")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerFileListResp>))
)]
async fn list_container_files(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(query): Query<ContainerFilesQuery>,
) -> LandscapeApiResult<ContainerFileListResp> {
    let path = if query.path.is_empty() { "/" } else { query.path.as_str() };
    let resp = state.container_service.list_container_files(id, path, query.changes_only).await?;
    LandscapeApiResp::success(resp)
}

#[derive(Debug, serde::Deserialize)]
struct ContainerFilePathQuery {
    path: String,
}

#[utoipa::path(
    get,
    path = "/containers/{id}/files/preview",
    tag = "Container",
    summary = "Preview a file in a native container",
    operation_id = "preview_container_file",
    params(
        ("id" = Uuid, Path, description = "Container ID"),
        ("path" = String, Query, description = "Container file path to preview")
    ),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerFilePreviewResp>))
)]
async fn preview_container_file(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(query): Query<ContainerFilePathQuery>,
) -> LandscapeApiResult<ContainerFilePreviewResp> {
    let resp = state.container_service.preview_container_file(id, &query.path).await?;
    LandscapeApiResp::success(resp)
}

fn build_attachment_content_disposition(raw_name: &str) -> String {
    let ascii_fallback: String = raw_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect();
    let fallback = if ascii_fallback.trim_matches('_').is_empty() {
        "download".to_string()
    } else {
        ascii_fallback
    };

    let mut encoded = String::with_capacity(raw_name.len());
    for &b in raw_name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            encoded.push(b as char);
        } else {
            let _ = std::fmt::Write::write_fmt(&mut encoded, format_args!("%{b:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

#[utoipa::path(
    get,
    path = "/containers/{id}/files/download",
    tag = "Container",
    summary = "Download a file from a native container",
    operation_id = "download_container_file",
    params(
        ("id" = Uuid, Path, description = "Container ID"),
        ("path" = String, Query, description = "Container file path to download")
    ),
    responses((status = 200, description = "File content", content_type = "application/octet-stream"))
)]
async fn download_container_file(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(query): Query<ContainerFilePathQuery>,
) -> Result<Response, crate::error::LandscapeApiError> {
    let opened = state.container_service.open_container_file(id, &query.path).await?;
    let disposition = build_attachment_content_disposition(&opened.name);

    let limited = tokio::fs::File::from_std(opened.file).take(opened.size);
    let stream = futures::stream::try_unfold(limited, |mut file| async move {
        let mut buf = vec![0u8; 64 * 1024];
        match file.read(&mut buf).await {
            Ok(0) => Ok(None),
            Ok(n) => {
                buf.truncate(n);
                Ok(Some((axum::body::Bytes::from(buf), file)))
            }
            Err(err) => Err(err),
        }
    });

    let mut resp = Response::new(Body::from_stream(stream));
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(val) = HeaderValue::from_str(&opened.size.to_string()) {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition)
            .unwrap_or_else(|_| HeaderValue::from_static("attachment; filename=\"download\"")),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
    Ok(resp)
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
// Container Registries
// ============================================================================

#[utoipa::path(
    get,
    path = "/registries",
    tag = "Container Images",
    summary = "List container registry configurations",
    operation_id = "list_container_registries",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerRegistry>>))
)]
async fn list_container_registries(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerRegistry>> {
    LandscapeApiResp::success(state.container_service.list_registries().await?)
}

#[utoipa::path(
    post,
    path = "/registries",
    tag = "Container Images",
    summary = "Create a container registry configuration",
    operation_id = "create_container_registry",
    request_body = ContainerRegistry,
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerRegistry>))
)]
async fn create_container_registry(
    State(state): State<LandscapeApp>,
    JsonBody(registry): JsonBody<ContainerRegistry>,
) -> LandscapeApiResult<ContainerRegistry> {
    let saved = state.container_service.write_registry(WriteMode::Insert, registry).await?;
    LandscapeApiResp::success(saved)
}

#[utoipa::path(
    get,
    path = "/registries/{id}",
    tag = "Container Images",
    summary = "Get a container registry configuration",
    operation_id = "get_container_registry",
    params(("id" = Uuid, Path, description = "Container registry ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerRegistry>))
)]
async fn get_container_registry(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<ContainerRegistry> {
    LandscapeApiResp::success(state.container_service.get_registry(id).await?)
}

#[utoipa::path(
    put,
    path = "/registries/{id}",
    tag = "Container Images",
    summary = "Update a container registry configuration",
    operation_id = "update_container_registry",
    params(("id" = Uuid, Path, description = "Container registry ID")),
    request_body = ContainerRegistry,
    responses((status = 200, description = "Success", body = CommonApiResp<ContainerRegistry>))
)]
async fn update_container_registry(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    JsonBody(mut registry): JsonBody<ContainerRegistry>,
) -> LandscapeApiResult<ContainerRegistry> {
    registry.id = id;
    let saved = state.container_service.write_registry(WriteMode::Update, registry).await?;
    LandscapeApiResp::success(saved)
}

#[utoipa::path(
    delete,
    path = "/registries/{id}",
    tag = "Container Images",
    summary = "Delete a container registry configuration",
    operation_id = "delete_container_registry",
    params(("id" = Uuid, Path, description = "Container registry ID")),
    responses((status = 200, description = "Success"))
)]
async fn delete_container_registry(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<()> {
    state.container_service.delete_registry(id).await?;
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
    let task_id = state.container_service.pull_image(pull).await?;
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

#[utoipa::path(
    post,
    path = "/images/tasks/{id}/cancel",
    tag = "Container Images",
    summary = "Cancel a container image pull",
    operation_id = "cancel_container_image_task",
    params(("id" = Uuid, Path, description = "Image pull task ID")),
    responses((status = 200, description = "Success"))
)]
async fn cancel_container_image_task(
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
) -> LandscapeApiResult<()> {
    state.container_service.pull_manager.cancel_task(id).await?;
    LandscapeApiResp::success(())
}

struct TempUploadGuard(std::path::PathBuf);

impl Drop for TempUploadGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[utoipa::path(
    post,
    path = "/images/import",
    tag = "Container Images",
    summary = "Import container images from a tar archive",
    operation_id = "import_container_image",
    request_body(content = UploadFileForm, content_type = "multipart/form-data"),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ContainerImageSummary>>))
)]
async fn import_container_image(
    State(state): State<LandscapeApp>,
    mut multipart: Multipart,
) -> LandscapeApiResult<Vec<ContainerImageSummary>> {
    // Admit uploads before allocating any disk space, including time queued for extraction.
    static UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _permit = UPLOADS.acquire().await.expect("static upload semaphore stays open");
    // Stream uploads outside `tmp/` so concurrent image GC cannot delete an active upload.
    let upload_dir = state.container_service.image_store().root().join("uploads");
    tokio::fs::create_dir_all(&upload_dir).await.map_err(|error| {
        tracing::error!("failed to create image import upload dir: {error}");
        ContainerApiError::ImportImageFailed
    })?;

    let tmp_path = upload_dir.join(format!("upload-{}.tar", Uuid::new_v4()));
    let _guard = TempUploadGuard(tmp_path.clone());

    let mut found_file = false;
    while let Some(mut field) = multipart.next_field().await.map_err(|error| {
        tracing::warn!("failed to read container image multipart upload: {error}");
        ContainerApiError::ImportImageFailed
    })? {
        if field.name() != Some("file") {
            continue;
        }
        found_file = true;
        let mut out = tokio::fs::File::create(&tmp_path).await.map_err(|error| {
            tracing::error!("failed to create temp upload file: {error}");
            ContainerApiError::ImportImageFailed
        })?;
        while let Some(chunk) = field.chunk().await.map_err(|error| {
            tracing::warn!("failed to read uploaded image chunk: {error}");
            ContainerApiError::ImportImageFailed
        })? {
            out.write_all(&chunk).await.map_err(|error| {
                tracing::error!("failed to write uploaded image chunk: {error}");
                ContainerApiError::ImportImageFailed
            })?;
        }
        out.flush().await.map_err(|error| {
            tracing::error!("failed to flush uploaded image file: {error}");
            ContainerApiError::ImportImageFailed
        })?;
        break;
    }

    if !found_file {
        return Err(ContainerApiError::ImportImageFailed.into());
    }

    let imported = state.container_service.import_image_tar(&tmp_path).await?;
    LandscapeApiResp::success(imported)
}

#[cfg(test)]
mod tests {
    use super::build_attachment_content_disposition;
    use axum::http::HeaderValue;

    #[test]
    fn content_disposition_always_produces_valid_ascii_header_with_rfc5987() {
        for name in ["app.conf", "测试.html", "图标 \"a\\b\r\n.svg", "中文"] {
            let value = build_attachment_content_disposition(name);
            assert!(
                HeaderValue::from_str(&value).is_ok(),
                "invalid HeaderValue for {name:?}: {value}"
            );
            assert!(value.starts_with("attachment; filename=\""));
            assert!(value.contains("filename*=UTF-8''"));
        }
    }
}
