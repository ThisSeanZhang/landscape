use landscape_common::database::error::DbError;
use landscape_common::domain::flow::DstIpRuleConfigError;
use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
use sea_orm::{DatabaseConnection, DatabaseTransaction, EntityTrait};

use super::entity::{DstIpRuleConfigActiveModel, DstIpRuleConfigEntity, DstIpRuleConfigModel};
use crate::DBId;
use crate::dns_rule::repository::ensure_flow_exists;
use crate::validator::{RepoValidator, reject};

#[derive(Clone)]
pub struct DstIpRuleRepository {
    db: DatabaseConnection,
}

impl DstIpRuleRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    DstIpRuleRepository,
    DstIpRuleConfigModel,
    DstIpRuleConfigEntity,
    DstIpRuleConfigActiveModel,
    WanIpRuleConfig,
    DBId
);

crate::impl_flow_store!(DstIpRuleRepository, DstIpRuleConfigModel, DstIpRuleConfigEntity);

#[async_trait::async_trait]
impl RepoValidator<WanIpRuleConfig> for DstIpRuleRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &WanIpRuleConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut WanIpRuleConfig,
    ) -> Result<(), DbError> {
        ensure_flow_exists(txn, config.flow_id).await?;
        if let Some(existing) = DstIpRuleConfigEntity::find_by_id(config.id).one(txn).await?
            && existing.flow_id != config.flow_id
        {
            return Err(reject(DstIpRuleConfigError::CannotChangeFlow(config.id)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod flow_existence_tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::flow::DstIpRuleConfigError;
    use landscape_common::domain::flow::config::FlowConfig;
    use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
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

    fn ip_rule(flow_id: FlowId) -> WanIpRuleConfig {
        WanIpRuleConfig {
            id: Uuid::new_v4(),
            name: None,
            index: 0,
            enable: true,
            mark: Default::default(),
            source: vec![],
            remark: String::new(),
            flow_id,
            override_dns: false,
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn upsert_flow_rule_succeeds_when_flow_exists() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert(flow(7)).await.unwrap();

        let rule = ip_rule(7);
        provider.dst_ip_rule_store().checked_upsert(rule.clone()).await.unwrap();

        let stored = provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(7));
    }

    #[tokio::test]
    async fn upsert_flow_rule_rejects_missing_flow() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = ip_rule(99);
        let result = provider.dst_ip_rule_store().checked_upsert(rule.clone()).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn default_flow_rule_succeeds_without_flow_config() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = ip_rule(landscape_common::domain::flow::DEFAULT_FLOW_ID);
        provider.dst_ip_rule_store().checked_upsert(rule.clone()).await.unwrap();

        let stored = provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(0));
    }

    #[tokio::test]
    async fn batch_upsert_rejects_all_when_any_flow_missing() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert(flow(7)).await.unwrap();

        let good = ip_rule(7);
        let bad = ip_rule(99);
        let result =
            provider.dst_ip_rule_store().checked_upsert_many(vec![good.clone(), bad]).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dst_ip_rule_store().find_by_id(good.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn moving_dst_ip_rule_across_flows_preserves_domain_error() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert(flow(7)).await.unwrap();
        provider.flow_rule_store().upsert(flow(8)).await.unwrap();

        let mut rule = provider.dst_ip_rule_store().checked_upsert(ip_rule(7)).await.unwrap().new;
        let id = rule.id;
        rule.flow_id = 8;

        let result = provider.dst_ip_rule_store().checked_upsert(rule).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::DstIpRule(
                DstIpRuleConfigError::CannotChangeFlow(err_id)
            ))) if err_id == id
        ));
    }
}
