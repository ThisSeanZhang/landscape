use axum::extract::{Path, State};

use bollard::{
    models::{ContainerCreateBody, ContainerSummary},
    query_parameters::{
        CreateContainerOptions, ListContainersOptions, RemoveContainerOptions,
        StartContainerOptions, StopContainerOptions,
    },
};

use image::get_docker_images_paths;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::{
    service::ServiceStatus,
    system::docker::{DockerCmd, DockerError},
};
use network::get_docker_networks_paths;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

mod image;
mod network;

pub fn get_docker_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_docker_status, start_docker_status, stop_docker_status))
        .routes(routes!(get_all_containers))
        .routes(routes!(run_container))
        .routes(routes!(run_cmd_container))
        .routes(routes!(start_container))
        .routes(routes!(stop_container))
        .routes(routes!(remove_container))
        .merge(get_docker_images_paths())
        .merge(get_docker_networks_paths())
}

#[utoipa::path(
    get,
    path = "/service",
    tag = "Docker",
    summary = "Get Docker event listener status",
    operation_id = "get_docker_status",
    responses((status = 200, description = "Success", body = CommonApiResp<ServiceStatus>))
)]
async fn get_docker_status(State(state): State<LandscapeApp>) -> LandscapeApiResult<ServiceStatus> {
    LandscapeApiResp::success(state.docker_service.status().await)
}

#[utoipa::path(
    post,
    path = "/service",
    tag = "Docker",
    summary = "Start listening for Docker events",
    operation_id = "start_docker_status",
    responses((status = 200, description = "Success", body = CommonApiResp<ServiceStatus>))
)]
async fn start_docker_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<ServiceStatus> {
    state.docker_service.start_to_listen_event().await;
    LandscapeApiResp::success(state.docker_service.status().await)
}

#[utoipa::path(
    delete,
    path = "/service",
    tag = "Docker",
    summary = "Stop listening for Docker events",
    operation_id = "stop_docker_status",
    responses((status = 200, description = "Success", body = CommonApiResp<ServiceStatus>))
)]
async fn stop_docker_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<ServiceStatus> {
    LandscapeApiResp::success(state.docker_service.stop().await)
}

#[utoipa::path(
    get,
    path = "/containers",
    tag = "Docker",
    summary = "List Docker containers",
    operation_id = "get_all_containers",
    responses((status = 200, description = "Success", body = inline(CommonApiResp<serde_json::Value>)))
)]
async fn get_all_containers(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ContainerSummary>> {
    let docker = state.docker_service.docker_client()?;
    let option = ListContainersOptions { all: true, ..Default::default() };
    let container_summarys =
        docker.list_containers(Some(option)).await.map_err(|_| DockerError::ListContainersError)?;

    LandscapeApiResp::success(container_summarys)
}

#[utoipa::path(
    post,
    path = "/containers/run/{container_name}",
    tag = "Docker",
    summary = "Create and start a Docker container",
    operation_id = "run_container",
    params(("container_name" = String, Path, description = "Container name")),
    request_body = serde_json::Value,
    responses((status = 200, description = "Success"))
)]
async fn run_container(
    State(state): State<LandscapeApp>,
    Path(container_name): Path<String>,
    JsonBody(container_config): JsonBody<ContainerCreateBody>,
) -> LandscapeApiResult<()> {
    let docker = state.docker_service.docker_client()?;
    if let Err(e) = &docker
        .create_container(
            Some(CreateContainerOptions {
                name: Some(container_name.clone()),
                platform: "".to_string(),
            }),
            container_config,
        )
        .await
    {
        tracing::error!("{:?}", e);
        Err(DockerError::CreateContainerError)?;
    } else {
        let query: Option<StartContainerOptions> = None;
        if let Err(e) = &docker.start_container(&container_name, query).await {
            tracing::error!("{:?}", e);
            Err(DockerError::StartContainerError)?;
        }
    }
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/containers/run_cmd",
    tag = "Docker",
    summary = "Run a container from a Docker command",
    operation_id = "run_cmd_container",
    request_body = DockerCmd,
    responses((status = 200, description = "Success"))
)]
async fn run_cmd_container(
    State(state): State<LandscapeApp>,
    JsonBody(docker_cmd): JsonBody<DockerCmd>,
) -> LandscapeApiResult<()> {
    if docker_cmd.execute_docker_command(&state.home_path).await.is_err() {
        Err(DockerError::FailToRunContainerByCmd)?;
    }
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/containers/start/{container_name}",
    tag = "Docker",
    summary = "Start a Docker container",
    operation_id = "start_container",
    params(("container_name" = String, Path, description = "Container name")),
    responses((status = 200, description = "Success"))
)]
async fn start_container(
    State(state): State<LandscapeApp>,
    Path(container_name): Path<String>,
) -> LandscapeApiResult<()> {
    let docker = state.docker_service.docker_client()?;
    if let Err(e) = &docker.start_container(&container_name, None::<StartContainerOptions>).await {
        tracing::error!("{:?}", e);
        Err(DockerError::StartContainerError)?;
    }

    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/containers/stop/{container_name}",
    tag = "Docker",
    summary = "Stop a Docker container",
    operation_id = "stop_container",
    params(("container_name" = String, Path, description = "Container name")),
    responses((status = 200, description = "Success"))
)]
async fn stop_container(
    State(state): State<LandscapeApp>,
    Path(container_name): Path<String>,
) -> LandscapeApiResult<()> {
    let docker = state.docker_service.docker_client()?;
    if let Err(e) = &docker.stop_container(&container_name, None::<StopContainerOptions>).await {
        tracing::error!("{:?}", e);
        Err(DockerError::StopContainerError)?;
    }

    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/containers/remove/{container_name}",
    tag = "Docker",
    summary = "Remove a Docker container",
    operation_id = "remove_container",
    params(("container_name" = String, Path, description = "Container name")),
    responses((status = 200, description = "Success"))
)]
async fn remove_container(
    State(state): State<LandscapeApp>,
    Path(container_name): Path<String>,
) -> LandscapeApiResult<()> {
    let docker = state.docker_service.docker_client()?;
    let config = RemoveContainerOptions { force: true, v: false, link: false };
    if let Err(e) = &docker.remove_container(&container_name, Some(config)).await {
        tracing::error!("{:?}", e);
        Err(DockerError::FailToRemoveContainer)?;
    }

    LandscapeApiResp::success(())
}
