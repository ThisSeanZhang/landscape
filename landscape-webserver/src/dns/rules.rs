use axum::extract::{Path, State};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::database::controller::{ConfigStoreController, ConfigStoreFlowController};
use landscape_common::database::{ConfigId, FlowId};
use landscape_common::domain::dns::rule::DnsRuleConfig;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_dns_rule_config_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_dns_rules, add_dns_rules))
        .routes(routes!(add_many_dns_rules))
        .routes(routes!(get_dns_rule, update_dns_rule, del_dns_rules))
        .routes(routes!(get_flow_dns_rules))
}

#[utoipa::path(
    get,
    path = "/rules",
    tag = "DNS Rules",
    summary = "List DNS rules",
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DnsRuleConfig>>))
)]
async fn get_dns_rules(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<Vec<DnsRuleConfig>> {
    let result = state.managed.dns_rule_service.list().await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/rules/flow/{flow_id}",
    tag = "DNS Rules",
    summary = "List DNS rules for a flow in priority order",
    params(("flow_id" = u32, Path, description = "Flow ID")),
    responses((status = 200, description = "Success", body = CommonApiResp<Vec<DnsRuleConfig>>))
)]
async fn get_flow_dns_rules(
    State(state): State<LandscapeApp>,
    Path(id): Path<FlowId>,
) -> LandscapeApiResult<Vec<DnsRuleConfig>> {
    let mut result = state.managed.dns_rule_service.list_flow_configs(id).await?;
    sort_flow_dns_rules(&mut result);
    LandscapeApiResp::success(result)
}

fn sort_flow_dns_rules(rules: &mut [DnsRuleConfig]) {
    rules.sort_by_key(|rule| (rule.index, rule.id));
}

#[utoipa::path(
    get,
    path = "/rules/{id}",
    tag = "DNS Rules",
    summary = "Get a DNS rule",
    params(("id" = Uuid, Path, description = "DNS rule ID")),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<DnsRuleConfig>),
        (status = 404, description = "Not found")
    )
)]
async fn get_dns_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<ConfigId>,
) -> LandscapeApiResult<DnsRuleConfig> {
    LandscapeApiResp::success(state.managed.dns_rule_service.find_or_err(id).await?)
}

#[utoipa::path(
    post,
    path = "/rules/batch",
    tag = "DNS Rules",
    summary = "Create DNS rules in bulk",
    request_body = Vec<DnsRuleConfig>,
    responses(
        (status = 200, description = "Success"),
        (status = 409, description = "Priority already in use (dns_rule.index_conflict) or duplicate ID (config.conflict)")
    )
)]
async fn add_many_dns_rules(
    State(state): State<LandscapeApp>,
    JsonBody(dns_rules): JsonBody<Vec<DnsRuleConfig>>,
) -> LandscapeApiResult<()> {
    state.managed.dns_rule_service.insert_many(dns_rules).await?;
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/rules",
    tag = "DNS Rules",
    summary = "Create a DNS rule",
    request_body = DnsRuleConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<DnsRuleConfig>),
        (status = 409, description = "Priority already in use (dns_rule.index_conflict) or duplicate ID (config.conflict)")
    )
)]
async fn add_dns_rules(
    State(state): State<LandscapeApp>,
    JsonBody(dns_rule): JsonBody<DnsRuleConfig>,
) -> LandscapeApiResult<DnsRuleConfig> {
    let result = state.managed.dns_rule_service.insert(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    put,
    path = "/rules/{id}",
    params(("id" = uuid::Uuid, Path)),
    tag = "DNS Rules",
    summary = "Update a DNS rule",
    request_body = DnsRuleConfig,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<DnsRuleConfig>),
        (status = 400, description = "Cannot move a rule to another flow (dns_rule.cannot_change_flow)"),
        (status = 409, description = "Priority already in use (dns_rule.index_conflict) or stale revision (config.conflict)")
    )
)]
async fn update_dns_rule(
    State(state): State<LandscapeApp>,
    Path(id): Path<uuid::Uuid>,
    JsonBody(mut dns_rule): JsonBody<DnsRuleConfig>,
) -> LandscapeApiResult<DnsRuleConfig> {
    dns_rule.id = id;
    let result = state.managed.dns_rule_service.update(dns_rule).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    delete,
    path = "/rules/{id}",
    tag = "DNS Rules",
    summary = "Delete a DNS rule",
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
    state.managed.dns_rule_service.delete_or_err(id).await?;
    LandscapeApiResp::success(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn conflicting_batch_returns_409_without_changing_rules_or_notifying_dns() {
        use axum::{http::StatusCode, response::IntoResponse};
        use landscape::dns::rule_service::DNSRuleService;
        use landscape_database::provider::LandscapeDBServiceProvider;
        use tokio::sync::mpsc;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let (tx, mut events) = mpsc::channel(2);
        let service = DNSRuleService::new(db, tx).await.unwrap();
        let initial = service.list().await.unwrap();
        let rule = |index| DnsRuleConfig { id: Uuid::new_v4(), index, ..initial[0].clone() };
        for batch in [vec![rule(1), rule(10000)], vec![rule(1), rule(1)]] {
            let index = batch[1].index;
            let err = service.insert_many(batch).await.unwrap_err();
            let response = crate::error::LandscapeApiError::from(err).into_response();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error_id"], "dns_rule.index_conflict");
            assert_eq!(body["args"], serde_json::json!({ "flow_id": 0, "index": index }));
            assert_eq!(
                body["message"],
                format!("DNS rule priority {index} is already in use in flow 0")
            );
            assert_eq!(
                serde_json::json!(service.list().await.unwrap()),
                serde_json::json!(initial)
            );
            assert!(matches!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        }
    }

    #[test]
    fn all_rule_writes_document_priority_conflicts() {
        let (_, spec) = get_dns_rule_config_paths().split_for_parts();
        let paths = serde_json::to_value(spec.paths).unwrap();
        for (path, method) in [("/rules", "post"), ("/rules/batch", "post"), ("/rules/{id}", "put")]
        {
            assert!(paths[path][method]["responses"]["409"].is_object(), "{method} {path}");
        }
    }

    #[test]
    fn flow_rules_use_uuid_to_break_priority_ties() {
        let rule = |index: u32, id: u128| -> DnsRuleConfig {
            serde_json::from_value(serde_json::json!({
                "id": Uuid::from_u128(id), "index": index, "name": "test",
                "enable": true, "upstream_id": Uuid::nil()
            }))
            .unwrap()
        };
        let mut rules = [rule(10000, 2), rule(10000, 1), rule(1, 3)];
        sort_flow_dns_rules(&mut rules);
        assert_eq!(rules.map(|r| r.id.as_u128()), [3, 1, 2]);
    }
}
