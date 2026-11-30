use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::ConfigStoreFlowController;
use landscape_common::{
    database::ConfigId, database::FlowId, database::controller::ConfigStoreController,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use landscape_common::domain::flow::{FlowRuleConfigError, FlowRuleError};

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

use landscape_common::domain::flow::api::ApiFlowConfig;

pub fn get_flow_rule_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_flow_rules, add_flow_rule))
        .routes(routes!(get_flow_rule, del_flow_rule))
        .routes(routes!(get_flow_rule_by_flow_id))
}

#[utoipa::path(
    get,
    path = "/rules",
    tag = "Flow Rules",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<ApiFlowConfig>>))
)]
async fn get_flow_rules(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<ApiFlowConfig>> {
    let mut result: Vec<ApiFlowConfig> =
        state.managed.flow_rule_service.list().await?.into_iter().map(Into::into).collect();
    result.sort_by_key(|a| a.flow_id);
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/rules/flow_id/{id}",
    tag = "Flow Rules",
    params(("id" = u32, Path, description = "Flow ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<ApiFlowConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_flow_rule_by_flow_id(
    State(state): State<LandscapeApp>,
    Path(id): Path<FlowId>,
) -> LandscapeApiResult<ApiFlowConfig> {
    let result = state.managed.flow_rule_service.list_flow_configs(id).await?;
    if let Some(config) = result.into_iter().next() {
        LandscapeApiResp::success(config.into())
    } else {
        Err(FlowRuleError::Config(FlowRuleConfigError::NotFound(Default::default())))?
    }
}

#[utoipa::path(
    get,
    path = "/rules/{id}",
    tag = "Flow Rules",
    params(("id" = Uuid, Path, description = "Flow rule config ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<ApiFlowConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_flow_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<ApiFlowConfig> {
    let result = state.managed.flow_rule_service.find_by_id(id).await?;
    if let Some(config) = result {
        LandscapeApiResp::success(config.into())
    } else {
        Err(FlowRuleError::Config(FlowRuleConfigError::NotFound(id)))?
    }
}

#[utoipa::path(
    post,
    path = "/rules",
    tag = "Flow Rules",
    request_body = ApiFlowConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<ApiFlowConfig>))
)]
async fn add_flow_rule(
    State(state): State<LandscapeApp>,
    JsonBody(flow_rule): JsonBody<ApiFlowConfig>,
) -> LandscapeApiResult<ApiFlowConfig> {
    let result = state.managed.flow_rule_service.checked_set(flow_rule.into()).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    delete,
    path = "/rules/{id}",
    tag = "Flow Rules",
    params(("id" = Uuid, Path, description = "Flow rule config ID")),
    responses(
        (status = 200, description = "Success"),
        (status = 404, description = "Not found")
    )
)]
async fn del_flow_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.flow_rule_service.delete_flow_cascade(id).await?;
    LandscapeApiResp::success(())
}
