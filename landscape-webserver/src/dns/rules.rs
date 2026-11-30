use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::{ConfigStoreController, ConfigStoreFlowController};
use landscape_common::database::{ConfigId, FlowId};
use landscape_common::domain::dns::rule::DNSRuleConfig;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use landscape_common::domain::dns::rule::{DnsRuleConfigError, DnsRuleError};

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dns_rule_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_dns_rules, add_dns_rules))
        .routes(routes!(add_many_dns_rules))
        .routes(routes!(get_dns_rule, del_dns_rules))
        .routes(routes!(get_flow_dns_rules))
}

async fn ensure_flow_id_unchanged(
    state: &LandscapeApp,
    config: &DNSRuleConfig,
) -> Result<(), DnsRuleError> {
    if let Some(existing) = state.managed.dns_rule_service.find_by_id(config.id).await?
        && existing.flow_id != config.flow_id
    {
        return Err(DnsRuleConfigError::CannotChangeFlow(config.id).into());
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/rules",
    tag = "DNS Rules",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DNSRuleConfig>>))
)]
async fn get_dns_rules(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DNSRuleConfig>> {
    let result = state.managed.dns_rule_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/rules/flow/{flow_id}",
    tag = "DNS Rules",
    params(("flow_id" = u32, Path, description = "Flow ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DNSRuleConfig>>))
)]
async fn get_flow_dns_rules(
    State(state): State<LandscapeApp>,
    Path(id): Path<FlowId>,
) -> LandscapeApiResult<Vec<DNSRuleConfig>> {
    let mut result = state.managed.dns_rule_service.list_flow_configs(id).await?;
    result.sort_by_key(|a| a.index);
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/rules/{id}",
    tag = "DNS Rules",
    params(("id" = Uuid, Path, description = "DNS rule ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<DNSRuleConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_dns_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DNSRuleConfig> {
    LandscapeApiResp::success(state.managed.dns_rule_service.find_required(id).await?)
}

#[utoipa::path(
    post,
    path = "/rules/batch",
    tag = "DNS Rules",
    request_body = Vec<DNSRuleConfig>,
    responses((status = 200, description = "Success"))
)]
async fn add_many_dns_rules(
    State(state): State<LandscapeApp>,
    JsonBody(dns_rules): JsonBody<Vec<DNSRuleConfig>>,
) -> LandscapeApiResult<()> {
    for dns_rule in &dns_rules {
        ensure_flow_id_unchanged(&state, dns_rule).await?;
    }
    state.managed.dns_rule_service.checked_set_list(dns_rules).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/rules",
    tag = "DNS Rules",
    request_body = DNSRuleConfig,
    responses((status = 200, description = "Success", body = CommonApiResp<DNSRuleConfig>))
)]
async fn add_dns_rules(
    State(state): State<LandscapeApp>,
    JsonBody(dns_rule): JsonBody<DNSRuleConfig>,
) -> LandscapeApiResult<DNSRuleConfig> {
    ensure_flow_id_unchanged(&state, &dns_rule).await?;
    let result = state.managed.dns_rule_service.checked_set(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    delete,
    path = "/rules/{id}",
    tag = "DNS Rules",
    params(("id" = Uuid, Path, description = "DNS rule ID")),
    responses(
        (status = 200, description = "Success"),
        (status = 404, description = "Not found")
    )
)]
async fn del_dns_rules(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<()> {
    state.managed.dns_rule_service.delete_required(id).await?;
    LandscapeApiResp::success(())
}
