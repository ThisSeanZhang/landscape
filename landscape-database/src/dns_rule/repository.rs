use landscape_common::database::FlowId;
use landscape_common::database::error::DbError;
use landscape_common::domain::dns::rule::{DNSRuleConfig, DnsRuleConfigError};
use landscape_common::domain::flow::{DEFAULT_FLOW_ID, FlowRuleConfigError};
use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};

use crate::flow_rule::entity::{Column as FlowConfigColumn, FlowConfigEntity};
use crate::validator::{RepoValidator, reject};
use crate::{
    DBId,
    dns_rule::entity::{DNSRuleConfigActiveModel, DNSRuleConfigEntity, DNSRuleConfigModel},
};

#[derive(Clone)]
pub struct DNSRuleRepository {
    db: DatabaseConnection,
}

impl DNSRuleRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

pub(crate) async fn ensure_flow_exists(
    txn: &DatabaseTransaction,
    flow_id: FlowId,
) -> Result<(), DbError> {
    if flow_id == DEFAULT_FLOW_ID {
        return Ok(());
    }
    let exists = FlowConfigEntity::find()
        .filter(FlowConfigColumn::FlowId.eq(flow_id))
        .one(txn)
        .await
        .map_err(DbError::database)?;
    if exists.is_none() {
        return Err(reject(FlowRuleConfigError::FlowIdNotFound(flow_id)));
    }
    Ok(())
}

crate::impl_repository!(
    DNSRuleRepository,
    DNSRuleConfigModel,
    DNSRuleConfigEntity,
    DNSRuleConfigActiveModel,
    DNSRuleConfig,
    DBId
);

crate::impl_flow_store!(DNSRuleRepository, DNSRuleConfigModel, DNSRuleConfigEntity);

#[async_trait::async_trait]
impl RepoValidator<DNSRuleConfig> for DNSRuleRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &DNSRuleConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut DNSRuleConfig,
    ) -> Result<(), DbError> {
        if let Some(existing) =
            DNSRuleConfigEntity::find_by_id(config.id).one(txn).await.map_err(DbError::database)?
            && existing.flow_id != config.flow_id
        {
            return Err(reject(DnsRuleConfigError::CannotChangeFlow(config.id)));
        }
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &DNSRuleConfig,
    ) -> Result<(), DbError> {
        ensure_flow_exists(txn, config.flow_id).await
    }
}

#[cfg(test)]
mod flow_existence_tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::dns::rule::{DNSRuleConfig, DnsRuleConfigError, FilterResult};
    use landscape_common::domain::flow::config::FlowConfig;
    use landscape_common::domain::flow::qos::QosClass;
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn flow(flow_id: FlowId) -> FlowConfig {
        FlowConfig {
            id: Uuid::new_v4(),
            enable: true,
            flow_id,
            flow_match_rules: vec![],
            flow_targets: vec![],
            balance_mode: Default::default(),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    fn dns_rule(flow_id: FlowId) -> DNSRuleConfig {
        DNSRuleConfig {
            id: Uuid::new_v4(),
            name: format!("dns-{flow_id}"),
            index: 0,
            enable: true,
            filter: FilterResult::default(),
            upstream_id: Uuid::new_v4(),
            mark: Default::default(),
            qos: None,
            source: vec![],
            flow_id,
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn qos_round_trips_through_storage() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();

        let mut rule = dns_rule(7);
        rule.qos = Some(QosClass::Bulk);
        provider.dns_rule_store().insert(rule.clone()).await.unwrap();
        let stored = provider.dns_rule_store().find_by_id(rule.id).await.unwrap().unwrap();
        assert_eq!(stored.qos, Some(QosClass::Bulk));

        // Unset must persist as NULL and decode back to None, not to the
        // default class (BestEffort).
        let mut plain = dns_rule(7);
        plain.index = 1;
        plain.name = "dns-7-plain".to_string();
        provider.dns_rule_store().insert(plain.clone()).await.unwrap();
        let stored = provider.dns_rule_store().find_by_id(plain.id).await.unwrap().unwrap();
        assert_eq!(stored.qos, None);
    }

    #[tokio::test]
    async fn insert_flow_rule_succeeds_when_flow_exists() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();

        let rule = dns_rule(7);
        provider.dns_rule_store().insert(rule.clone()).await.unwrap();

        let stored = provider.dns_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(7));
    }

    #[tokio::test]
    async fn insert_flow_rule_rejects_missing_flow() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = dns_rule(99);
        let result = provider.dns_rule_store().insert(rule.clone()).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dns_rule_store().find_by_id(rule.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn default_flow_rule_succeeds_without_flow_config() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = dns_rule(landscape_common::domain::flow::DEFAULT_FLOW_ID);
        provider.dns_rule_store().insert(rule.clone()).await.unwrap();

        let stored = provider.dns_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(0));
    }

    #[tokio::test]
    async fn batch_insert_rejects_all_when_any_flow_missing() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();

        let good = dns_rule(7);
        let bad = dns_rule(99);
        let result = provider.dns_rule_store().insert_many(vec![good.clone(), bad]).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dns_rule_store().find_by_id(good.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn moving_dns_rule_across_flows_preserves_domain_error() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();
        provider.flow_rule_store().upsert_unchecked(flow(8)).await.unwrap();

        let mut rule = provider.dns_rule_store().insert(dns_rule(7)).await.unwrap().new;
        let id = rule.id;
        rule.flow_id = 8;

        let result = provider.dns_rule_store().update(rule).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::DnsRule(
                DnsRuleConfigError::CannotChangeFlow(err_id)
            ))) if err_id == id
        ));
    }
}
