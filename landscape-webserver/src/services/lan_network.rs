//! Persist the desired LAN topology and apply it under the lifecycle lock.
use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::domain::lan::network::{
    CreateLanNetworkConfig, LanNetworkConfig, LanNetworkMemberConfig, UpdateLanNetworkConfig,
};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    LandscapeApp,
    api::{JsonBody, LandscapeApiResp},
    error::LandscapeApiResult,
};

pub fn get_lan_network_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(lan_switch_status))
        .routes(routes!(get_lan_port_memberships, replace_lan_port_memberships))
        .routes(routes!(list_lan_networks, create_lan_network))
        .routes(routes!(get_lan_network, update_lan_network, delete_lan_network))
        .routes(routes!(list_lan_network_members))
        .routes(routes!(save_lan_network_member, remove_lan_network_member))
}

#[utoipa::path(get, path="/lan-networks", tag="LAN Network",
    responses((status=200, description="Configured LANs", body=CommonApiResp<Vec<LanNetworkConfig>>)))]
async fn list_lan_networks(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<LanNetworkConfig>> {
    LandscapeApiResp::success(app.managed.lan_network_service.list().await?)
}

#[utoipa::path(post, path="/lan-networks", tag="LAN Network",
    request_body=CreateLanNetworkConfig,
    responses((status=200, description="Created LAN", body=CommonApiResp<LanNetworkConfig>)))]
async fn create_lan_network(
    State(app): State<LandscapeApp>,
    JsonBody(body): JsonBody<CreateLanNetworkConfig>,
) -> LandscapeApiResult<LanNetworkConfig> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let network = app.managed.lan_network_service.create(body).await?;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(network)
}

#[utoipa::path(get, path="/lan-networks/{id}", tag="LAN Network",
    params(("id" = Uuid, Path)),
    responses((status=200, description="Configured LAN", body=CommonApiResp<LanNetworkConfig>)))]
async fn get_lan_network(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<LanNetworkConfig> {
    LandscapeApiResp::success(app.managed.lan_network_service.get(id).await?)
}

#[utoipa::path(put, path="/lan-networks/{id}", tag="LAN Network",
    params(("id" = Uuid, Path)), request_body=UpdateLanNetworkConfig,
    responses((status=200, description="Updated LAN", body=CommonApiResp<LanNetworkConfig>)))]
async fn update_lan_network(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(body): JsonBody<UpdateLanNetworkConfig>,
) -> LandscapeApiResult<LanNetworkConfig> {
    let mut config: LanNetworkConfig = body.into();
    config.id = id;
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let network = app.managed.lan_network_service.update(config).await?;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(network)
}

/// Removes the LAN, its members and services, and unbinds enrolled devices.
#[utoipa::path(delete, path="/lan-networks/{id}", tag="LAN Network",
    params(("id" = Uuid, Path)), responses((status=200, description="Deleted LAN")))]
async fn delete_lan_network(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let deleted = app.managed.lan_network_service.delete(id).await?;
    state.forget(id);
    app.apply_lan_network_deleted(deleted).await;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(get, path="/lan-networks/{id}/members", tag="LAN Network",
    params(("id" = Uuid, Path)),
    responses((status=200, description="LAN members", body=CommonApiResp<Vec<LanNetworkMemberConfig>>)))]
async fn list_lan_network_members(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<Vec<LanNetworkMemberConfig>> {
    LandscapeApiResp::success(app.managed.lan_network_service.members(id).await?)
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct SaveLanNetworkMember {
    tagged: bool,
    /// Omit when adding a port. Echo its last version when changing its mode.
    update_at: Option<f64>,
}

#[utoipa::path(put, path="/lan-networks/{id}/members/{iface_name}", tag="LAN Network",
    params(("id" = Uuid, Path), ("iface_name" = String, Path)), request_body=SaveLanNetworkMember,
    responses((status=200, description="Saved member", body=CommonApiResp<LanNetworkMemberConfig>),
              (status=409, description="Conflicting membership or stale version")))]
async fn save_lan_network_member(
    State(app): State<LandscapeApp>,
    Path((id, iface_name)): Path<(ConfigId, String)>,
    JsonBody(body): JsonBody<SaveLanNetworkMember>,
) -> LandscapeApiResult<LanNetworkMemberConfig> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let member = app
        .managed
        .lan_network_service
        .save_member(id, iface_name, body.tagged, body.update_at)
        .await?;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(member)
}

#[utoipa::path(delete, path="/lan-networks/{id}/members/{iface_name}", tag="LAN Network",
    params(("id" = Uuid, Path), ("iface_name" = String, Path)),
    responses((status=200, description="Removed member")))]
async fn remove_lan_network_member(
    State(app): State<LandscapeApp>,
    Path((id, iface_name)): Path<(ConfigId, String)>,
) -> LandscapeApiResult<()> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    app.managed.lan_network_service.remove_member(id, iface_name).await?;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(())
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct LanSwitchStatus {
    pending: bool,
    missing_ports: Vec<String>,
}

#[utoipa::path(get, path="/lan-networks/status", tag="LAN Network",
    responses((status=200, description="Switch reconciliation status", body=CommonApiResp<LanSwitchStatus>)))]
async fn lan_switch_status(State(app): State<LandscapeApp>) -> LandscapeApiResult<LanSwitchStatus> {
    let state = app.managed.lan_lifecycle.state.lock().await;
    LandscapeApiResp::success(LanSwitchStatus {
        pending: state.pending,
        missing_ports: state.missing_ports.iter().cloned().collect(),
    })
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct ReplaceLanPortMemberships {
    /// Original LAN IDs and their last-seen update_at values.
    versions: std::collections::BTreeMap<uuid::Uuid, f64>,
    /// Complete desired set. True means tagged, false selects the port PVID.
    tagged_by_network: std::collections::BTreeMap<uuid::Uuid, bool>,
}

#[utoipa::path(get, path="/lan-networks/ports/{iface_name}", tag="LAN Network",
    params(("iface_name" = String, Path)),
    responses((status=200, description="Port memberships", body=CommonApiResp<Vec<LanNetworkMemberConfig>>)))]
async fn get_lan_port_memberships(
    State(app): State<LandscapeApp>,
    Path(name): Path<String>,
) -> LandscapeApiResult<Vec<LanNetworkMemberConfig>> {
    LandscapeApiResp::success(app.managed.lan_network_service.port_memberships(&name).await?)
}

#[utoipa::path(put, path="/lan-networks/ports/{iface_name}", tag="LAN Network",
    params(("iface_name" = String, Path)), request_body=ReplaceLanPortMemberships,
    responses((status=200, description="Saved port memberships", body=CommonApiResp<Vec<LanNetworkMemberConfig>>)))]
async fn replace_lan_port_memberships(
    State(app): State<LandscapeApp>,
    Path(name): Path<String>,
    JsonBody(body): JsonBody<ReplaceLanPortMemberships>,
) -> LandscapeApiResult<Vec<LanNetworkMemberConfig>> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let members = app
        .managed
        .lan_network_service
        .replace_port(&name, &body.versions, &body.tagged_by_network)
        .await?;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(members)
}
