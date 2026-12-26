use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::device::{
    CreateDeviceTag, DeviceTag, EnrolledDevice, ValidateIpPayload,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::JsonBody;
use crate::{LandscapeApp, api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_enrolled_device_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_enrolled_devices, push_enrolled_device))
        .routes(routes!(list_device_tags, create_device_tag))
        .routes(routes!(get_device_tag, update_device_tag, delete_device_tag))
        .routes(routes!(handle_validate_ip))
        .routes(routes!(get_enrolled_device, update_enrolled_device, delete_enrolled_device))
        .routes(routes!(check_iface_validity))
}

#[utoipa::path(
    get,
    path = "/check_invalid/{lan_network_id}",
    tag = "Enrolled Devices",
    summary = "Find device bindings outside the LAN subnet",
    params(("lan_network_id" = uuid::Uuid, Path, description = "LAN network ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<EnrolledDevice>>))
)]
async fn check_iface_validity(
    State(app): State<LandscapeApp>,
    Path(lan_network_id): Path<uuid::Uuid>,
) -> LandscapeApiResult<Vec<EnrolledDevice>> {
    // 获取该网络的 DHCP 范围用于校验
    let config = app.managed.dhcp_v4_server_service.find_by_id(lan_network_id).await?;

    if let Some(c) = config {
        let invalid = app
            .managed
            .enrolled_device_service
            .find_out_of_range_bindings(
                lan_network_id,
                c.config.server_ip_addr,
                c.config.network_mask,
            )
            .await?;

        LandscapeApiResp::success(invalid)
    } else {
        // 如果网卡没开 DHCP，可以认为该网卡下的所有绑定都是"失效"的，或者返回空（由具体逻辑定）
        // 这里根据需求，既然是为了"修改后提醒"，没开 DHCP 说明可能被删除了。
        LandscapeApiResp::success(vec![])
    }
}

#[utoipa::path(
    post,
    path = "/validate_ip",
    tag = "Enrolled Devices",
    summary = "Check whether an IPv4 address belongs to a LAN subnet",
    request_body = ValidateIpPayload,
    responses((status = 200, description = "Success", body = CommonApiResp<bool>))
)]
async fn handle_validate_ip(
    State(app): State<LandscapeApp>,
    JsonBody(payload): JsonBody<ValidateIpPayload>,
) -> LandscapeApiResult<bool> {
    let result = app
        .managed
        .enrolled_device_service
        .validate_ip_range(payload.lan_network_id, payload.ipv4)
        .await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/all",
    tag = "Enrolled Devices",
    summary = "List enrolled devices",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<EnrolledDevice>>))
)]
async fn list_enrolled_devices(
    State(app): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<EnrolledDevice>> {
    let result = app.managed.enrolled_device_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Enrolled Devices",
    summary = "Get an enrolled device",
    params(("id" = Uuid, Path, description = "Enrolled device ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Option<EnrolledDevice>>))
)]
async fn get_enrolled_device(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<Option<EnrolledDevice>> {
    LandscapeApiResp::success(app.managed.enrolled_device_service.find_by_id(id).await?)
}

#[utoipa::path(
    post,
    path = "/all",
    tag = "Enrolled Devices",
    summary = "Enroll a device",
    request_body = EnrolledDevice,
    responses((status = 200, description = "Success"))
)]
async fn push_enrolled_device(
    State(app): State<LandscapeApp>,
    JsonBody(payload): JsonBody<EnrolledDevice>,
) -> LandscapeApiResult<()> {
    app.managed.enrolled_device_service.insert(payload).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Enrolled Devices",
    summary = "Update an enrolled device",
    params(("id" = Uuid, Path, description = "Enrolled device ID")),
    request_body = EnrolledDevice,
    responses((status = 200, description = "Success"))
)]
async fn update_enrolled_device(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(mut payload): JsonBody<EnrolledDevice>,
) -> LandscapeApiResult<()> {
    payload.id = id;
    app.managed.enrolled_device_service.update(payload).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Enrolled Devices",
    summary = "Remove an enrolled device",
    params(("id" = Uuid, Path, description = "Enrolled device ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn delete_enrolled_device(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    app.managed.enrolled_device_service.delete(id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    get, path = "/tags", tag = "Enrolled Devices",
    summary = "List device tags",
    responses((status = 200, description = "Device tags", body = CommonApiResp<Vec<DeviceTag>>))
)]
async fn list_device_tags(State(app): State<LandscapeApp>) -> LandscapeApiResult<Vec<DeviceTag>> {
    LandscapeApiResp::success(app.managed.enrolled_device_service.list_tags().await?)
}

#[utoipa::path(
    post, path = "/tags", tag = "Enrolled Devices", request_body = CreateDeviceTag,
    summary = "Create a device tag",
    responses((status = 200, description = "Created tag", body = CommonApiResp<DeviceTag>))
)]
async fn create_device_tag(
    State(app): State<LandscapeApp>,
    JsonBody(input): JsonBody<CreateDeviceTag>,
) -> LandscapeApiResult<DeviceTag> {
    let tag = DeviceTag::new(input.name, input.color);
    LandscapeApiResp::success(app.managed.enrolled_device_service.create_tag(tag).await?)
}

#[utoipa::path(
    get, path = "/tags/{id}", tag = "Enrolled Devices",
    summary = "Get a device tag",
    params(("id" = Uuid, Path, description = "Tag ID")),
    responses(
        (status = 200, description = "Device tag", body = CommonApiResp<DeviceTag>),
        (status = 404, description = "Tag not found")
    )
)]
async fn get_device_tag(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DeviceTag> {
    LandscapeApiResp::success(app.managed.enrolled_device_service.get_tag(id).await?)
}

#[utoipa::path(
    put, path = "/tags/{id}", tag = "Enrolled Devices", request_body = DeviceTag,
    summary = "Update a device tag",
    params(("id" = Uuid, Path, description = "Tag ID")),
    responses((status = 200, description = "Updated tag", body = CommonApiResp<DeviceTag>))
)]
async fn update_device_tag(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(mut tag): JsonBody<DeviceTag>,
) -> LandscapeApiResult<DeviceTag> {
    tag.id = id;
    LandscapeApiResp::success(app.managed.enrolled_device_service.update_tag(tag).await?)
}

#[utoipa::path(
    delete, path = "/tags/{id}", tag = "Enrolled Devices",
    summary = "Delete a device tag",
    params(("id" = Uuid, Path, description = "Tag ID")),
    responses((status = 200, description = "Tag removed from all devices"))
)]
async fn delete_device_tag(
    State(app): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    app.managed.enrolled_device_service.delete_tag(id).await?;
    LandscapeApiResp::success(())
}
