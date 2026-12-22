use std::collections::HashMap;

use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::domain::iface::DeviceKind;
use landscape_common::domain::wan::link::{
    CreateWanLinkConfig, UpdateWanLinkConfig, WanLinkConfig, WanLinkConfigError, WanLinkError,
    WanLinkKind, WanLinkSectionsSnapshot, WanLinkServiceError, WanLinkStatus,
};
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

fn public_config(mut config: WanLinkConfig) -> WanLinkConfig {
    config.portal.expected_profile_update_at = None;
    config.portal.credentials.has_password =
        config.portal.credentials.password.as_deref().is_some_and(|p| !p.is_empty());
    config.portal.credentials.password = None;
    config.portal.credentials.clear_password = false;
    config
}

fn sanitize_portal_credentials_for_create(payload: &mut WanLinkConfig) {
    if payload.portal.credentials.clear_password
        || payload.portal.credentials.password.as_deref() == Some("")
    {
        payload.portal.credentials.password = None;
    }
    payload.portal.credentials.clear_password = false;
    payload.portal.credentials.has_password = false;
}

fn preserve_portal_password(payload: &mut WanLinkConfig, old: &WanLinkConfig) {
    let clear = payload.portal.credentials.clear_password;
    payload.portal.credentials.clear_password = false;
    payload.portal.credentials.has_password = false;
    if clear || payload.portal.credentials.password.as_deref() == Some("") {
        payload.portal.credentials.password = None;
        return;
    }
    if payload.portal.credentials.password.is_some() {
        return;
    }
    let same_profile = payload.portal.profile_id == old.portal.profile_id;
    let same_username = payload.portal.credentials.username == old.portal.credentials.username;
    if same_profile
        && same_username
        && old.portal.credentials.password.as_deref().is_some_and(|p| !p.is_empty())
    {
        payload.portal.credentials.password.clone_from(&old.portal.credentials.password);
    }
}

pub fn get_wan_link_paths() -> OpenApiRouter<LandscapeApp> {
    // utoipa_axum 0.3: one `routes!` invocation per path — every handler in
    // a call is folded onto the same MethodRouter.
    OpenApiRouter::new()
        .routes(routes!(list_wan_links, create_wan_link))
        .routes(routes!(get_all_wan_link_status))
        .routes(routes!(get_wan_link_runtime_status))
        .routes(routes!(get_wan_link, update_wan_link, delete_wan_link))
}

#[utoipa::path(
    get,
    path = "/wan-links",
    tag = "WAN Link",
    summary = "List WAN links",
    operation_id = "list_wan_links",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<WanLinkConfig>>))
)]
async fn list_wan_links(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<WanLinkConfig>> {
    LandscapeApiResp::success(
        state.managed.wan_link_service.list().await?.into_iter().map(public_config).collect(),
    )
}

#[utoipa::path(
    get,
    path = "/wan-links/status",
    tag = "WAN Link",
    summary = "List WAN link statuses",
    operation_id = "get_all_wan_link_status",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, WanLinkStatus>>))
)]
async fn get_all_wan_link_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, WanLinkStatus>> {
    LandscapeApiResp::success(state.managed.wan_link_service.get_link_statuses().await)
}

#[utoipa::path(
    get,
    path = "/wan-links/{id}/runtime-status",
    tag = "WAN Link",
    summary = "Get runtime details for a WAN link",
    operation_id = "get_wan_link_runtime_status",
    params(("id" = Uuid, Path, description = "WAN link ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanLinkSectionsSnapshot>),
        (status = 404, description = "Not found")
    )
)]
async fn get_wan_link_runtime_status(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<WanLinkSectionsSnapshot> {
    if let Some(snapshot) = state.managed.wan_link_service.get_section_runtime_status(id) {
        LandscapeApiResp::success(snapshot)
    } else {
        Err(WanLinkError::Service(WanLinkServiceError::RuntimeStatusNotFound(id)))?
    }
}

#[utoipa::path(
    get,
    path = "/wan-links/{id}",
    tag = "WAN Link",
    summary = "Get a WAN link",
    operation_id = "get_wan_link",
    params(("id" = Uuid, Path, description = "WAN link ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanLinkConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_wan_link(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<WanLinkConfig> {
    LandscapeApiResp::success(public_config(state.managed.wan_link_service.find_or_err(id).await?))
}

#[utoipa::path(
    post,
    path = "/wan-links",
    tag = "WAN Link",
    summary = "Create a WAN link",
    operation_id = "create_wan_link",
    request_body = CreateWanLinkConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanLinkConfig>),
        (status = 409, description = "WAN link or selected Portal profile version changed"),
        (status = 422, description = "Invalid WAN link configuration, including nested VLAN tags")
    )
)]
async fn create_wan_link(
    State(state): State<LandscapeApp>,
    JsonBody(payload): JsonBody<CreateWanLinkConfig>,
) -> LandscapeApiResult<WanLinkConfig> {
    // id/update_at are server-assigned by the DTO conversion.
    let mut payload: WanLinkConfig = payload.into();
    sanitize_portal_credentials_for_create(&mut payload);
    validate_wan_link(&payload, None).await?;
    LandscapeApiResp::success(public_config(
        state.managed.wan_link_service.insert_service_config(payload).await?,
    ))
}

fn check_wan_link_version(
    payload: &WanLinkConfig,
    old: &WanLinkConfig,
) -> Result<(), WanLinkError> {
    if payload.update_at != old.update_at {
        return Err(WanLinkError::Database(DbError::Conflict));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/wan-links/{id}",
    tag = "WAN Link",
    summary = "Update a WAN link",
    operation_id = "update_wan_link",
    params(("id" = Uuid, Path, description = "WAN link ID")),
    request_body = UpdateWanLinkConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanLinkConfig>),
        (status = 404, description = "Not found"),
        (status = 409, description = "WAN link or selected Portal profile version changed"),
        (status = 422, description = "Invalid WAN link configuration, including nested VLAN tags")
    )
)]
async fn update_wan_link(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(body): JsonBody<UpdateWanLinkConfig>,
) -> LandscapeApiResult<WanLinkConfig> {
    let old = state.managed.wan_link_service.find_or_err(id).await?;
    // Path id wins; update_at must echo the client's last-seen version.
    let mut payload: WanLinkConfig = body.into();
    payload.id = id;
    check_wan_link_version(&payload, &old)?;
    preserve_portal_password(&mut payload, &old);
    validate_wan_link(&payload, Some(&old)).await?;
    LandscapeApiResp::success(public_config(
        state.managed.wan_link_service.update_service_config(payload).await?,
    ))
}

#[utoipa::path(
    delete,
    path = "/wan-links/{id}",
    tag = "WAN Link",
    summary = "Delete a WAN link",
    operation_id = "delete_wan_link",
    params(("id" = Uuid, Path, description = "WAN link ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<ServiceStatus>>))
)]
async fn delete_wan_link(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<Option<ServiceStatus>> {
    if let Some(config) = state.managed.wan_link_service.find_by_id(id).await?
        && matches!(config.session.kind, WanLinkKind::Pppd { .. })
        && config.active()
        && landscape::get_iface_by_name(&config.attach_iface_name).await.is_some()
    {
        // A missing carrier prevents even a disable-only update. Allow orphan cleanup.
        Err(WanLinkError::Service(WanLinkServiceError::DeleteEnabledPppdLink(id)))?;
    }
    LandscapeApiResp::success(state.managed.wan_link_service.delete_and_stop_service(id).await?)
}

/// Runtime-state (netlink) validation only. Cross-link rules and the WAN
/// zone check live in `WanLinkRepository`'s `RepoValidator`, injected
/// into the checked write path; section-level rules live in
/// `ValidatableConfig for WanLinkConfig`. `old` is the stored config when
/// updating.
async fn validate_wan_link(
    config: &WanLinkConfig,
    old: Option<&WanLinkConfig>,
) -> Result<(), WanLinkError> {
    let iface = landscape::get_iface_by_name(&config.attach_iface_name).await.ok_or_else(|| {
        WanLinkServiceError::AttachIfaceMissing { iface_name: config.attach_iface_name.clone() }
    })?;
    config.validate_vlan_carrier(matches!(iface.dev_kind, DeviceKind::Vlan))?;

    // A new ppp device must not collide with a live interface; an unchanged
    // ppp_iface_name is skipped: the live interface is the link's own ppp
    // device (created by its pppd).
    if let WanLinkKind::Pppd { ppp_iface_name, .. } = &config.session.kind {
        let unchanged_name = old.is_some_and(|old| {
            matches!(&old.session.kind, WanLinkKind::Pppd { ppp_iface_name: n, .. } if n == ppp_iface_name)
        });
        if !unchanged_name && landscape::get_iface_by_name(ppp_iface_name).await.is_some() {
            return Err(WanLinkConfigError::PppIfaceConflictsWithExisting {
                ppp_iface_name: ppp_iface_name.clone(),
            }
            .into());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::LandscapeApiError;

    #[test]
    fn wan_link_portal_password_is_write_only_and_only_preserved_for_same_binding() {
        let profile_a = uuid::Uuid::new_v4();
        let profile_b = uuid::Uuid::new_v4();
        let config: WanLinkConfig = serde_json::from_value(serde_json::json!({
            "attach_iface_name": "eth0",
            "session": {},
            "portal": {
                "profile_id": profile_a,
                "credentials": {"username": "demo", "password": "hidden"}
            }
        }))
        .unwrap();
        let response = serde_json::to_value(public_config(config.clone())).unwrap();
        assert_eq!(
            response["portal"]["credentials"],
            serde_json::json!({"username": "demo", "has_password": true})
        );

        let mut empty = config.clone();
        empty.portal.expected_profile_update_at = Some(123.0);
        empty.portal.credentials.password = Some(String::new());
        let public = public_config(empty.clone());
        assert!(!public.portal.credentials.has_password);
        assert_eq!(public.portal.expected_profile_update_at, None);
        let mut create = empty.clone();
        sanitize_portal_credentials_for_create(&mut create);
        assert_eq!(create.portal.credentials.password, None);
        preserve_portal_password(&mut empty, &config);
        assert_eq!(empty.portal.credentials.password, None);

        // Unrelated edit with same profile_id + username preserves stored password.
        let body: UpdateWanLinkConfig = serde_json::from_value(response.clone()).unwrap();
        let mut edited: WanLinkConfig = body.into();
        preserve_portal_password(&mut edited, &config);
        assert_eq!(edited.portal.credentials.password.as_deref(), Some("hidden"));
        assert!(!edited.portal.credentials.has_password);
        assert!(!edited.portal.credentials.clear_password);

        // Explicitly replacing password overwrites it.
        edited.portal.credentials.password = Some("changed".into());
        preserve_portal_password(&mut edited, &config);
        assert_eq!(edited.portal.credentials.password.as_deref(), Some("changed"));

        // Switching to a different profile must NOT silently reuse the old password.
        let mut switched: WanLinkConfig =
            serde_json::from_value::<UpdateWanLinkConfig>(response.clone()).unwrap().into();
        switched.portal.profile_id = Some(profile_b);
        preserve_portal_password(&mut switched, &config);
        assert_eq!(switched.portal.credentials.password, None);

        // Changing username must NOT silently reuse the old password.
        let mut renamed: WanLinkConfig =
            serde_json::from_value::<UpdateWanLinkConfig>(response.clone()).unwrap().into();
        renamed.portal.credentials.username = "other".into();
        preserve_portal_password(&mut renamed, &config);
        assert_eq!(renamed.portal.credentials.password, None);

        // Detaching / submitting `"portal": {}` clears stored password.
        let mut detached_json = response.clone();
        detached_json["portal"] = serde_json::json!({});
        let mut detached: WanLinkConfig =
            serde_json::from_value::<UpdateWanLinkConfig>(detached_json).unwrap().into();
        preserve_portal_password(&mut detached, &config);
        assert_eq!(detached.portal.credentials.password, None);

        // Explicit `clear_password: true` removes stored password even on same profile + username.
        let mut cleared: WanLinkConfig =
            serde_json::from_value::<UpdateWanLinkConfig>(response.clone()).unwrap().into();
        cleared.portal.credentials.clear_password = true;
        preserve_portal_password(&mut cleared, &config);
        assert_eq!(cleared.portal.credentials.password, None);
        assert!(!cleared.portal.credentials.clear_password);

        // Stale update_at fails with Conflict before credential validation can return 422.
        let mut stale: WanLinkConfig =
            serde_json::from_value::<UpdateWanLinkConfig>(response).unwrap().into();
        let mut newer = config.clone();
        newer.update_at = config.update_at + 1.0;
        newer.portal.credentials.username = "renamed".into();
        let err = LandscapeApiError::WanLink(check_wan_link_version(&stale, &newer).unwrap_err());
        assert_eq!(err.error_id(), "config.conflict");
        assert_eq!(err.http_status(), axum::http::StatusCode::CONFLICT);
        stale.update_at = newer.update_at;
        check_wan_link_version(&stale, &newer).unwrap();
    }

    #[test]
    fn wan_link_requests_require_nested_session() {
        let mut payload = serde_json::json!({
            "attach_iface_name": "eth0",
            "v4": {"enable":true, "model":{"t":"dhcp_client"}}
        });
        assert!(serde_json::from_value::<CreateWanLinkConfig>(payload.clone()).is_err());
        payload["session"] =
            serde_json::json!({"v4": payload.as_object_mut().unwrap().remove("v4").unwrap()});
        let body: CreateWanLinkConfig = serde_json::from_value(payload).unwrap();
        let link: WanLinkConfig = body.into();
        assert!(link.active());
        let mut response = serde_json::to_value(link).unwrap();
        for key in ["kind", "v4", "pd"] {
            assert!(response.get(key).is_none());
            assert!(response["session"].get(key).is_some());
        }
        assert!(serde_json::from_value::<UpdateWanLinkConfig>(response.clone()).is_ok());
        response.as_object_mut().unwrap().remove("session");
        assert!(serde_json::from_value::<UpdateWanLinkConfig>(response).is_err());
    }

    #[test]
    fn create_payload_only_allows_direct_links_on_vlan_interfaces() {
        for tags in [
            serde_json::json!({"t":"none"}),
            serde_json::json!({"t":"single","vid":41}),
            serde_json::json!({"t":"qinq","s_vid":80,"c_vid":41}),
        ] {
            let body: CreateWanLinkConfig = serde_json::from_value(serde_json::json!({
                "session": {},
                "attach_iface_name": "guest", "vlan": tags,
            }))
            .unwrap();
            let config: WanLinkConfig = body.into();
            config.validate_vlan_carrier(false).unwrap();
            let result = config.validate_vlan_carrier(true);
            if tags["t"] == "none" {
                result.unwrap();
            } else {
                let err = LandscapeApiError::WanLink(WanLinkError::from(result.unwrap_err()));
                assert_eq!(err.error_id(), "wan_link.vlan.nested");
                assert_eq!(err.http_status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);
                assert_eq!(err.error_args(), serde_json::json!({"iface_name": "guest"}));
            }
        }
    }
}
