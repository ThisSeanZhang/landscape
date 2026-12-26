use std::net::SocketAddr;

use axum::Extension;
use axum::extract::{ConnectInfo, FromRef, State};
use landscape::sys_service::auth_service::{AuthContext, AuthService};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::auth::{
    AuthSessionInfo, PasswordChangeError, ResetLocalPasswordRequest,
};
use landscape_common::system::config::{ChangePasswordRequest, ConfigUpdateError};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{JsonBody, LandscapeApiResp};
use crate::auth::check_credentials;
use crate::error::LandscapeApiResult;

pub(super) fn paths<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    AuthService: FromRef<S>,
{
    OpenApiRouter::new()
        .routes(routes!(get_auth_session))
        .routes(routes!(update_auth_config))
        .routes(routes!(reset_local_password))
}

#[utoipa::path(
    get,
    path = "/config/auth/session",
    tag = "System Config",
    summary = "Get the current login mode and available local administrator accounts",
    operation_id = "get_auth_session",
    responses(
        (status = 200, description = "Current session", body = CommonApiResp<AuthSessionInfo>),
        (status = 401, description = "Administrator login required")
    )
)]
async fn get_auth_session(
    State(auth): State<AuthService>,
    Extension(ctx): Extension<AuthContext>,
) -> LandscapeApiResult<AuthSessionInfo> {
    LandscapeApiResp::success(auth.session_info(&ctx).await?)
}

#[utoipa::path(
    post,
    path = "/config/edit/auth",
    tag = "System Config",
    summary = "Change the administrator password",
    operation_id = "change_password",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Password changed successfully"),
        (status = 400, description = "Validation error"),
        (status = 409, description = "Password is managed by startup arguments or the environment")
    )
)]
pub async fn update_auth_config(
    State(auth): State<AuthService>,
    Extension(ctx): Extension<AuthContext>,
    JsonBody(req): JsonBody<ChangePasswordRequest>,
) -> LandscapeApiResult<()> {
    auth.change_password(ctx.user_id, req).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/config/edit/auth/reset",
    tag = "System Config",
    summary = "Reset a local administrator password using the temporary login",
    operation_id = "reset_local_password",
    request_body = ResetLocalPasswordRequest,
    responses(
        (status = 200, description = "Local password reset"),
        (status = 400, description = "Incorrect temporary password or invalid new password"),
        (status = 401, description = "Administrator login required"),
        (status = 403, description = "Temporary login required"),
        (status = 409, description = "Selected account unavailable or changed"),
        (status = 429, description = "Too many attempts")
    )
)]
async fn reset_local_password(
    State(auth): State<AuthService>,
    Extension(ctx): Extension<AuthContext>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    JsonBody(req): JsonBody<ResetLocalPasswordRequest>,
) -> LandscapeApiResult<()> {
    check_credentials(addr.ip(), auth.reset_local_password(&ctx, req), |err| {
        matches!(err, ConfigUpdateError::Password(PasswordChangeError::TemporaryPasswordIncorrect))
    })
    .await?;
    LandscapeApiResp::success(())
}

#[cfg(test)]
mod tests;
