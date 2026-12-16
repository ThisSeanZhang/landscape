//! Persist the desired LAN topology and apply it under the lifecycle lock.
use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::domain::lan::network::{
    CreateLanNetworkConfig, LanIfaceStatus, LanNetworkConfig, LanNetworkMemberConfig,
    LanTopologySnapshot, ReplaceLanTopology, UpdateLanNetworkConfig,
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
        .routes(routes!(get_lan_topology, replace_lan_topology))
        .routes(routes!(validate_lan_topology))
        .routes(routes!(get_lan_iface_memberships, replace_lan_iface_memberships))
        .routes(routes!(list_lan_networks, create_lan_network))
        .routes(routes!(get_lan_network, update_lan_network, delete_lan_network))
        .routes(routes!(list_lan_network_members))
        .routes(routes!(save_lan_network_member, remove_lan_network_member))
}

/// Read networks and memberships from one database snapshot.
#[utoipa::path(get, path="/lan-networks/topology", tag="LAN Network",
    responses((status=200, description="Versioned LAN topology", body=CommonApiResp<LanTopologySnapshot>)))]
async fn get_lan_topology(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<LanTopologySnapshot> {
    LandscapeApiResp::success(app.managed.lan_network_service.topology_snapshot().await?)
}

/// Check the proposed final configuration and revision without writing or touching the kernel.
#[utoipa::path(post, path="/lan-networks/topology/validate", tag="LAN Network",
    request_body=ReplaceLanTopology,
    responses((status=200, description="Valid LAN topology"),
              (status=409, description="Stale revision or conflicting VLAN membership"),
              (status=422, description="Invalid LAN topology or deletion list")))]
async fn validate_lan_topology(
    State(app): State<LandscapeApp>,
    JsonBody(body): JsonBody<ReplaceLanTopology>,
) -> LandscapeApiResult<()> {
    app.managed.lan_network_service.validate_replacement(&body).await?;
    LandscapeApiResp::success(())
}

/// Replace the complete topology. Omitted memberships are removed. Removed LANs
/// must also appear in delete_ids, which deletes their services and unbinds devices.
#[utoipa::path(put, path="/lan-networks/topology", tag="LAN Network",
    request_body=ReplaceLanTopology,
    responses((status=200, description="Saved LAN topology", body=CommonApiResp<LanTopologySnapshot>),
              (status=409, description="Stale revision or conflicting VLAN membership"),
              (status=422, description="Invalid LAN topology or deletion list"),
              (status=503, description="Saved, pending kernel retry. Reload the topology before editing again.")))]
async fn replace_lan_topology(
    State(app): State<LandscapeApp>,
    JsonBody(body): JsonBody<ReplaceLanTopology>,
) -> LandscapeApiResult<LanTopologySnapshot> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let (snapshot, deleted) = app.managed.lan_network_service.replace_topology(&body).await?;
    for network in deleted {
        state.forget(network.id);
        app.apply_lan_network_deleted(network).await;
    }
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(snapshot)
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
    /// Omit when adding an interface. Echo its last version when changing its mode.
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
struct LanSviStatus {
    vid: u16,
    ifindex: u32,
    up: bool,
    mac: String,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct LanSwitchStatus {
    ifaces: Vec<LanIfaceStatus>,
    svis: Vec<LanSviStatus>,
    pending: bool,
    missing_ifaces: Vec<String>,
}

#[utoipa::path(get, path="/lan-networks/status", tag="LAN Network",
    responses((status=200, description="Switch reconciliation status", body=CommonApiResp<LanSwitchStatus>)))]
async fn lan_switch_status(State(app): State<LandscapeApp>) -> LandscapeApiResult<LanSwitchStatus> {
    let state = app.managed.lan_lifecycle.state.lock().await;
    let live = landscape::netlink::lan_switch::snapshot()
        .await
        .map_err(|error| landscape_common::database::error::DbError::Internal(error.to_string()))?;
    let (ifaces, svis) = live
        .as_ref()
        .map(|state_live| {
            let svis = state_live
                .interfaces
                .iter()
                .map(|(&vid, link)| LanSviStatus {
                    vid,
                    ifindex: link.index,
                    up: link.up,
                    mac: link.mac.to_string(),
                })
                .collect();
            (state.members.iface_status(state_live), svis)
        })
        .unwrap_or_default();
    LandscapeApiResp::success(LanSwitchStatus {
        ifaces,
        svis,
        pending: state.pending,
        missing_ifaces: state.missing_ifaces.iter().cloned().collect(),
    })
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct ReplaceLanIfaceMemberships {
    /// Original LAN IDs and their last-seen update_at values.
    versions: std::collections::BTreeMap<uuid::Uuid, f64>,
    /// Complete desired set. True means tagged, false selects the interface PVID.
    tagged_by_network: std::collections::BTreeMap<uuid::Uuid, bool>,
}

#[utoipa::path(get, path="/lan-networks/ifaces/{iface_name}", tag="LAN Network",
    params(("iface_name" = String, Path)),
    responses((status=200, description="Interface memberships", body=CommonApiResp<Vec<LanNetworkMemberConfig>>)))]
async fn get_lan_iface_memberships(
    State(app): State<LandscapeApp>,
    Path(name): Path<String>,
) -> LandscapeApiResult<Vec<LanNetworkMemberConfig>> {
    LandscapeApiResp::success(app.managed.lan_network_service.iface_memberships(&name).await?)
}

#[utoipa::path(put, path="/lan-networks/ifaces/{iface_name}", tag="LAN Network",
    params(("iface_name" = String, Path)), request_body=ReplaceLanIfaceMemberships,
    responses((status=200, description="Saved interface memberships", body=CommonApiResp<Vec<LanNetworkMemberConfig>>)))]
async fn replace_lan_iface_memberships(
    State(app): State<LandscapeApp>,
    Path(name): Path<String>,
    JsonBody(body): JsonBody<ReplaceLanIfaceMemberships>,
) -> LandscapeApiResult<Vec<LanNetworkMemberConfig>> {
    let mut state = app.managed.lan_lifecycle.state.lock().await;
    let members = app
        .managed
        .lan_network_service
        .replace_iface_memberships(&name, &body.versions, &body.tagged_by_network)
        .await?;
    app.apply_lan(&mut state).await?;
    LandscapeApiResp::success(members)
}
