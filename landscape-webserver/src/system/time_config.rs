use crate::app::system_config::{SystemConfigChange, SystemConfigEditor};
use axum::extract::State;
use landscape::sys_service::config_service::LandscapeConfigService;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::config::{
    GetTimeConfigResponse, LandscapeTimeConfig, UpdateTimeConfigRequest,
};
use landscape_common::system::time::time_sync::TimeSyncStatus;

use crate::LandscapeApp;
use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

#[utoipa::path(
    get,
    path = "/time/sync_status",
    tag = "System Config",
    summary = "Get clock synchronization status",
    operation_id = "get_time_sync_status",
    responses((status = 200, description = "Success", body = CommonApiResp<TimeSyncStatus>))
)]
pub async fn get_time_sync_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<TimeSyncStatus> {
    LandscapeApiResp::success(state.system.time_service().status())
}

#[utoipa::path(
    post,
    path = "/time/sync_now",
    tag = "System Config",
    summary = "Synchronize the system clock now",
    operation_id = "sync_time_now",
    responses((status = 200, description = "Success"))
)]
pub async fn sync_time_now(State(state): State<LandscapeApp>) -> LandscapeApiResult<()> {
    state.system.time_service().sync_now()?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get,
    path = "/config/edit/time",
    tag = "System Config",
    summary = "Get editable time settings",
    operation_id = "get_time_config",
    responses((status = 200, description = "Success", body = CommonApiResp<GetTimeConfigResponse>))
)]
pub async fn get_time_config(
    State(config): State<LandscapeConfigService>,
) -> LandscapeApiResult<GetTimeConfigResponse> {
    let (time, hash) = config.get_time_config_from_file()?;
    LandscapeApiResp::success(GetTimeConfigResponse { time, hash })
}

#[utoipa::path(
    get,
    path = "/config/time",
    tag = "System Config",
    summary = "Get active time settings",
    operation_id = "get_time_config_fast",
    responses((status = 200, description = "Success", body = CommonApiResp<LandscapeTimeConfig>))
)]
pub async fn get_time_config_fast(
    State(config): State<LandscapeConfigService>,
) -> LandscapeApiResult<LandscapeTimeConfig> {
    let time_config = config.get_time_config_from_memory();
    LandscapeApiResp::success(time_config)
}

#[utoipa::path(
    post,
    path = "/config/edit/time",
    tag = "System Config",
    summary = "Update time settings",
    operation_id = "update_time_config",
    request_body = UpdateTimeConfigRequest,
    responses(
        (status = 200, description = "Runtime configuration committed"),
        (status = 400, description = "Invalid time server list"),
        (status = 409, description = "Configuration changed since it was read")
    )
)]
pub async fn update_time_config(
    State(editor): State<SystemConfigEditor>,
    JsonBody(payload): JsonBody<UpdateTimeConfigRequest>,
) -> LandscapeApiResult<()> {
    editor.apply(SystemConfigChange::Time(payload)).await?;
    LandscapeApiResp::success(())
}
