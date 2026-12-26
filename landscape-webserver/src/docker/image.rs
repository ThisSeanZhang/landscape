use crate::LandscapeApp;
use axum::extract::{Path, State};
use bollard::{
    models::ImageSummary,
    query_parameters::{ListImagesOptions, RemoveImageOptions},
};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::docker::DockerError;
use landscape_common::system::docker::image::{PullImageReq, PullImgTask};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

pub fn get_docker_images_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_all_images))
        .routes(routes!(pull_image_by_image_name))
        .routes(routes!(delete_image_by_id))
        .routes(routes!(get_current_task))
}

#[utoipa::path(
    get,
    path = "/images/tasks",
    tag = "Docker Images",
    summary = "List Docker image pull tasks",
    operation_id = "get_docker_pull_tasks",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<PullImgTask>>))
)]
async fn get_current_task(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<PullImgTask>> {
    LandscapeApiResp::success(state.docker_service.pull_manager.get_info().await)
}

#[utoipa::path(
    get,
    path = "/images",
    tag = "Docker Images",
    summary = "List local Docker images",
    operation_id = "get_all_docker_images",
    responses((status = 200, description = "Success", body = inline(CommonApiResp<serde_json::Value>)))
)]
async fn get_all_images(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ImageSummary>> {
    let docker = state.docker_service.docker_client()?;
    let option = ListImagesOptions { all: true, ..Default::default() };
    let summarys =
        docker.list_images(Some(option)).await.map_err(|_| DockerError::ListImagesError)?;
    LandscapeApiResp::success(summarys)
}

#[utoipa::path(
    post,
    path = "/images/pull",
    tag = "Docker Images",
    summary = "Pull a Docker image",
    operation_id = "pull_docker_image",
    request_body = PullImageReq,
    responses(
        (status = 200, description = "Pull queued"),
        (status = 429, description = "Docker image pull queue is full")
    )
)]
async fn pull_image_by_image_name(
    State(state): State<LandscapeApp>,
    JsonBody(pull): JsonBody<PullImageReq>,
) -> LandscapeApiResult<()> {
    let docker = state.docker_service.docker_client()?;
    state.docker_service.pull_manager.pull_img(pull.image_name, Some(docker)).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/images/{id}",
    tag = "Docker Images",
    summary = "Delete a Docker image",
    operation_id = "delete_docker_image",
    params(("id" = String, Path, description = "Image ID")),
    responses((status = 200, description = "Success"))
)]
async fn delete_image_by_id(
    State(state): State<LandscapeApp>,
    Path(image_id): Path<String>,
) -> LandscapeApiResult<()> {
    let docker = state.docker_service.docker_client()?;
    docker.remove_image(&image_id, None::<RemoveImageOptions>, None).await.map_err(|e| {
        tracing::error!("Failed to remove image {image_id}: {e:?}");
        DockerError::DeleteImageError
    })?;
    LandscapeApiResp::success(())
}

#[cfg(test)]
mod tests {
    use super::DockerError;
    use crate::error::LandscapeApiError;
    use axum::{http::StatusCode, response::IntoResponse};

    #[tokio::test]
    async fn full_pull_queue_returns_a_retryable_error() {
        let response = LandscapeApiError::from(DockerError::PullQueueFull).into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error_id"], "docker.pull_queue_full");
    }
}
