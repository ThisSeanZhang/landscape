use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::ConfigId;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::cert::account::CertAccountConfig;
use landscape_common::domain::cert::{CertConfigError, CertError};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_cert_account_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(list_cert_accounts, create_cert_account))
        .routes(routes!(get_cert_account, delete_cert_account))
        .routes(routes!(register_cert_account))
        .routes(routes!(verify_cert_account))
        .routes(routes!(deactivate_cert_account))
}

#[utoipa::path(
    get,
    path = "/accounts",
    tag = "Certificate Accounts",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<CertAccountConfig>>))
)]
async fn list_cert_accounts(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<CertAccountConfig>> {
    let result = state.managed.cert_account_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/accounts",
    tag = "Certificate Accounts",
    request_body = CertAccountConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<CertAccountConfig>))
)]
async fn create_cert_account(
    State(state): State<LandscapeApp>,
    JsonBody(account): JsonBody<CertAccountConfig>,
) -> LandscapeApiResult<CertAccountConfig> {
    if account.id != ConfigId::default() {
        state.managed.cert_service.ensure_account_mutation_allowed(account.id).await?;
    }
    let result = state.managed.cert_account_service.checked_set(account).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/accounts/{id}",
    tag = "Certificate Accounts",
    params(("id" = Uuid, Path, description = "Certificate account ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertAccountConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_cert_account(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertAccountConfig> {
    let result = state.managed.cert_account_service.find_by_id(id).await?;
    if let Some(config) = result {
        LandscapeApiResp::success(config)
    } else {
        Err(CertError::Config(CertConfigError::AccountNotFound(id)))?
    }
}

#[utoipa::path(
    delete,
    path = "/accounts/{id}",
    tag = "Certificate Accounts",
    params(("id" = Uuid, Path, description = "Certificate account ID")),
    responses(
        (status = 200, description = "Success"),
        (status = 404, description = "Not found")
    )
)]
async fn delete_cert_account(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.cert_service.ensure_account_mutation_allowed(id).await?;
    state.managed.cert_account_service.delete(id).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/accounts/{id}/register",
    tag = "Certificate Accounts",
    params(("id" = Uuid, Path, description = "Certificate account ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertAccountConfig>),
        (status = 404, description = "Not found"),
        (status = 400, description = "Staging not supported"),
        (status = 500, description = "Registration failed")
    )
)]
async fn register_cert_account(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertAccountConfig> {
    let result = state.managed.cert_account_service.register_account(id).await?;
    state.managed.cert_service.sync_account_status_hint(id, &result.status).await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/accounts/{id}/verify",
    tag = "Certificate Accounts",
    params(("id" = Uuid, Path, description = "Certificate account ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertAccountConfig>),
        (status = 404, description = "Not found"),
        (status = 500, description = "Verification failed")
    )
)]
async fn verify_cert_account(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertAccountConfig> {
    let result = state.managed.cert_account_service.verify_account(id).await?;
    state.managed.cert_service.sync_account_status_hint(id, &result.status).await;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/accounts/{id}/deactivate",
    tag = "Certificate Accounts",
    params(("id" = Uuid, Path, description = "Certificate account ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<CertAccountConfig>),
        (status = 404, description = "Not found"),
        (status = 500, description = "Deactivation failed")
    )
)]
async fn deactivate_cert_account(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<CertAccountConfig> {
    state.managed.cert_service.ensure_account_mutation_allowed(id).await?;
    let result = state.managed.cert_account_service.deactivate_account(id).await?;
    state.managed.cert_service.sync_account_status_hint(id, &result.status).await;
    LandscapeApiResp::success(result)
}
