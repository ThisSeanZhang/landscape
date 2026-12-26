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
        .routes(routes!(get_flow_rule, update_flow_rule, del_flow_rule))
        .routes(routes!(get_flow_rule_by_flow_id))
}

#[utoipa::path(
    get,
    path = "/rules",
    tag = "Flow Rules",
    summary = "List traffic flow rules",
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
    summary = "Find a rule by flow ID",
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
    summary = "Get a traffic flow rule by rule ID",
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
    LandscapeApiResp::success(state.managed.flow_rule_service.find_or_err(id).await?.into())
}

#[utoipa::path(
    post,
    path = "/rules",
    tag = "Flow Rules",
    summary = "Create a traffic flow rule",
    request_body = ApiFlowConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<ApiFlowConfig>))
)]
async fn add_flow_rule(
    State(state): State<LandscapeApp>,
    JsonBody(flow_rule): JsonBody<ApiFlowConfig>,
) -> LandscapeApiResult<ApiFlowConfig> {
    let result = state.managed.flow_rule_service.insert(flow_rule.into()).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    put,
    path = "/rules/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "Flow Rules",
    summary = "Update a traffic flow rule",
    request_body = ApiFlowConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<ApiFlowConfig>))
)]
async fn update_flow_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut flow_rule): JsonBody<ApiFlowConfig>,
) -> LandscapeApiResult<ApiFlowConfig> {
    flow_rule.id = id;
    let result = state.managed.flow_rule_service.update(flow_rule.into()).await?;
    LandscapeApiResp::success(result.into())
}

#[utoipa::path(
    delete,
    path = "/rules/{id}",
    tag = "Flow Rules",
    summary = "Delete a traffic flow rule",
    params(("id" = Uuid, Path, description = "Flow rule config ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_flow_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.flow_rule_service.delete(id).await?;
    LandscapeApiResp::success(())
}
