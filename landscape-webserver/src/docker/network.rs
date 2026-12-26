use axum::extract::State;
use landscape::docker::network::inspect_all_networks;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::docker::DockerError;
use landscape_common::system::docker::network::LandscapeDockerNetwork;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_docker_networks_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().routes(routes!(get_all_networks))
}

#[utoipa::path(
    get,
    path = "/networks",
    tag = "Docker Networks",
    summary = "List Docker networks",
    operation_id = "get_all_docker_networks",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<LandscapeDockerNetwork>>))
)]
async fn get_all_networks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<LandscapeDockerNetwork>> {
    let docker = state.docker_service.docker_client()?;
    let networks =
        inspect_all_networks(&docker).await.map_err(|_| DockerError::ListNetworksError)?;

    LandscapeApiResp::success(networks)
}
