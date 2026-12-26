use axum::extract::{FromRef, Path, Query, State};
use landscape::sys_service::config_service::LandscapeConfigService;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::ui::dashboard::{DashboardLayout, DashboardProfile};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::LandscapeApiResult;

pub(super) fn paths<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    LandscapeConfigService: FromRef<S>,
{
    OpenApiRouter::new().routes(routes!(
        get_dashboard_layout,
        save_dashboard_layout,
        reset_dashboard_layout
    ))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct DashboardLayoutResponse {
    /// Absence selects the built-in layout. A saved empty widget list stays empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false, nullable = false)]
    layout: Option<DashboardLayout>,
}

#[utoipa::path(
    get, path = "/dashboard/{profile}", tag = "Dashboard",
    summary = "Get the layout for a dashboard profile",
    params(("profile" = DashboardProfile, Path)),
    responses((status = 200, description = "Success", body = CommonApiResp<DashboardLayoutResponse>))
)]
async fn get_dashboard_layout(
    State(config): State<LandscapeConfigService>,
    Path(profile): Path<DashboardProfile>,
) -> LandscapeApiResult<DashboardLayoutResponse> {
    LandscapeApiResp::success(DashboardLayoutResponse {
        layout: config.dashboard_layout(profile).await?,
    })
}

#[utoipa::path(
    put, path = "/dashboard/{profile}", tag = "Dashboard",
    summary = "Save the layout for a dashboard profile",
    params(("profile" = DashboardProfile, Path)),
    request_body = DashboardLayout,
    responses((status = 200, description = "Success", body = CommonApiResp<DashboardLayout>), (status = 409, description = "Layout changed"))
)]
async fn save_dashboard_layout(
    State(config): State<LandscapeConfigService>,
    Path(profile): Path<DashboardProfile>,
    JsonBody(layout): JsonBody<DashboardLayout>,
) -> LandscapeApiResult<DashboardLayout> {
    LandscapeApiResp::success(config.save_dashboard_layout(profile, layout).await?)
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ResetDashboardQuery {
    updated_at: i64,
}

#[utoipa::path(
    delete, path = "/dashboard/{profile}", tag = "Dashboard",
    summary = "Reset a dashboard profile to its default layout",
    params(("profile" = DashboardProfile, Path), ResetDashboardQuery),
    responses((status = 200, description = "Default layout restored"), (status = 409, description = "Layout changed"))
)]
async fn reset_dashboard_layout(
    State(config): State<LandscapeConfigService>,
    Path(profile): Path<DashboardProfile>,
    Query(query): Query<ResetDashboardQuery>,
) -> LandscapeApiResult<()> {
    config.reset_dashboard_layout(profile, query.updated_at).await?;
    LandscapeApiResp::success(())
}

#[cfg(test)]
mod tests;
