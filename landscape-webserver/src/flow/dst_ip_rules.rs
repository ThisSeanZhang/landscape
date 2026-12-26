use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::{ConfigStoreController, ConfigStoreFlowController};
use landscape_common::database::{ConfigId, FlowId};
use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dst_ip_rule_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_dst_ip_rules, add_dst_ip_rules))
        .routes(routes!(add_many_dst_ip_rules))
        .routes(routes!(get_dst_ip_rule, modify_dst_ip_rules, del_dst_ip_rule))
        .routes(routes!(get_flow_dst_ip_rules))
}

#[utoipa::path(
    get,
    path = "/dst_ip_rules",
    tag = "Destination IP Rules",
    summary = "List destination IP rules",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<WanIpRuleConfig>>))
)]
async fn get_dst_ip_rules(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<WanIpRuleConfig>> {
    let result = state.managed.dst_ip_rule_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/dst_ip_rules/flow/{flow_id}",
    tag = "Destination IP Rules",
    summary = "List destination IP rules for a flow",
    params(("flow_id" = u32, Path, description = "Flow ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<WanIpRuleConfig>>))
)]
async fn get_flow_dst_ip_rules(
    State(state): State<LandscapeApp>,
    Path(id): Path<FlowId>,
) -> LandscapeApiResult<Vec<WanIpRuleConfig>> {
    let mut result = state.managed.dst_ip_rule_service.list_flow_configs(id).await?;
    result.sort_by_key(|a| a.index);
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/dst_ip_rules/{id}",
    tag = "Destination IP Rules",
    summary = "Get a destination IP rule",
    params(("id" = Uuid, Path, description = "Destination IP rule ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<WanIpRuleConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_dst_ip_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<WanIpRuleConfig> {
    LandscapeApiResp::success(state.managed.dst_ip_rule_service.find_or_err(id).await?)
}

#[utoipa::path(
    put,
    path = "/dst_ip_rules/{id}",
    tag = "Destination IP Rules",
    summary = "Update a destination IP rule",
    params(("id" = Uuid, Path, description = "Destination IP rule ID")),
    request_body = WanIpRuleConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<WanIpRuleConfig>))
)]
async fn modify_dst_ip_rules(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
    JsonBody(mut rule): JsonBody<WanIpRuleConfig>,
) -> LandscapeApiResult<WanIpRuleConfig> {
    rule.id = id;
    let result = state.managed.dst_ip_rule_service.update(rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/dst_ip_rules",
    tag = "Destination IP Rules",
    summary = "Create a destination IP rule",
    request_body = WanIpRuleConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<WanIpRuleConfig>))
)]
async fn add_dst_ip_rules(
    State(state): State<LandscapeApp>,
    JsonBody(rule): JsonBody<WanIpRuleConfig>,
) -> LandscapeApiResult<WanIpRuleConfig> {
    let result = state.managed.dst_ip_rule_service.insert(rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/dst_ip_rules/batch",
    tag = "Destination IP Rules",
    summary = "Create destination IP rules in bulk",
    request_body = Vec<WanIpRuleConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_dst_ip_rules(
    State(state): State<LandscapeApp>,
    JsonBody(rules): JsonBody<Vec<WanIpRuleConfig>>,
) -> LandscapeApiResult<()> {
    state.managed.dst_ip_rule_service.insert_many(rules).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    delete,
    path = "/dst_ip_rules/{id}",
    tag = "Destination IP Rules",
    summary = "Delete a destination IP rule",
    params(("id" = Uuid, Path, description = "Destination IP rule ID")),
    responses((status = 200, description = "Deleted or already absent"))
)]
async fn del_dst_ip_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.dst_ip_rule_service.delete(id).await?;
    LandscapeApiResp::success(())
}
