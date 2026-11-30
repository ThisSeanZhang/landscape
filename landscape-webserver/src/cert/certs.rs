use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::cert::order::{CertConfig, CertParsedInfo};
use landscape_common::domain::cert::runtime::CertTaskProgress;
use landscape_common::domain::cert::{CertConfigError, CertError};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_cert_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_certs, create_cert))
        .routes(routes!(get_cert, delete_cert))
        .routes(routes!(get_cert_info))
        .routes(routes!(list_cert_tasks))
        .routes(routes!(issue_cert))
        .routes(routes!(cancel_cert))
        .routes(routes!(revoke_cert))
        .routes(routes!(renew_cert))
}

#[utoipa::path(
    get,
    path = "/certs/tasks",
    tag = "Certificates",
    responses((status = 200, description = "In-flight issuance task progress", body = CommonApiResp<Vec<CertTaskProgress>>))
)]
async fn list_cert_tasks(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<CertTaskProgress>> {
    LandscapeApiResp::success(state.managed.cert_service.task_progress_snapshot())
}

#[utoipa::path(
    get,
    path = "/certs",
    tag = "Certificates",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<CertConfig>>))
)]
async fn list_certs(State(state): State<LandscapeApp>) -> LandscapeApiResult<Vec<CertConfig>> {
    let result = state.managed.cert_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/certs",
    tag = "Certificates",
    request_body = CertConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<CertConfig>))
)]
async fn create_cert(
    State(state): State<LandscapeApp>,
    JsonBody(config): JsonBody<CertConfig>,
) -> LandscapeApiResult<CertConfig> {
    let result = state.managed.cert_service.create_or_update_cert(config).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/certs/{id}",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_cert(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertConfig> {
    let result = state.managed.cert_service.find_by_id(id).await?;
    if let Some(config) = result {
        LandscapeApiResp::success(config)
    } else {
        Err(CertError::Config(CertConfigError::CertNotFound(id)))?
    }
}

#[utoipa::path(
    get,
    path = "/certs/{id}/info",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertParsedInfo>),
        (status = 404, description = "Not found"),
        (status = 500, description = "Parse failed")
    )
)]
async fn get_cert_info(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertParsedInfo> {
    let result = state.managed.cert_service.get_cert_info(id).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    delete,
    path = "/certs/{id}",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success"),
        (status = 404, description = "Not found")
    )
)]
async fn delete_cert(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.cert_service.delete_with_notify(id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/certs/{id}/issue",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertConfig>),
        (status = 404, description = "Not found"),
        (status = 500, description = "Issuance failed")
    )
)]
async fn issue_cert(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertConfig> {
    let result = state.managed.cert_service.issue_cert(id).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/certs/{id}/cancel",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertConfig>),
        (status = 404, description = "Not found"),
        (status = 409, description = "Invalid status transition")
    )
)]
async fn cancel_cert(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertConfig> {
    let result = state.managed.cert_service.cancel_cert(id).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/certs/{id}/revoke",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertConfig>),
        (status = 404, description = "Not found"),
        (status = 500, description = "Revocation failed")
    )
)]
async fn revoke_cert(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertConfig> {
    let result = state.managed.cert_service.revoke_cert(id).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/certs/{id}/renew",
    tag = "Certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertConfig>),
        (status = 404, description = "Not found"),
        (status = 500, description = "Renewal failed")
    )
)]
async fn renew_cert(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertConfig> {
    let result = state.managed.cert_service.renew_cert(id).await?;
    LandscapeApiResp::success(result)
}
