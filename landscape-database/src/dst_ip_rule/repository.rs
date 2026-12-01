use landscape_common::database::FlowId;
use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::database::validator::{StoreValidator, ValidatableConfig};
use landscape_common::domain::flow::DEFAULT_FLOW_ID;
use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
    TransactionTrait,
};

use super::entity::{DstIpRuleConfigActiveModel, DstIpRuleConfigEntity, DstIpRuleConfigModel};
use crate::DBId;
use crate::flow_rule::entity::{Column as FlowConfigColumn, FlowConfigEntity};
use crate::writer::{StoreWriter, UpsertErr, txn_retry_loop};

#[derive(Clone)]
pub struct DstIpRuleRepository {
    db: DatabaseConnection,
}

impl DstIpRuleRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    // REPO_DESIGN: `impl_repository!` cannot run cross-domain validation inside
    // the write txn yet, so these methods hand-roll a `txn_retry_loop!` that
    // checks flow existence and writes the rule(s) in one transaction. Fold
    // them back into the macro once its redesign runs cross-domain validation
    // inside the write transaction.
    pub async fn checked_upsert_flow_rule(
        &self,
        mut config: WanIpRuleConfig,
    ) -> Result<Change<WanIpRuleConfig>, DbError> {
        self.validate_for_checked_write(&mut config).await?;
        let writer = StoreWriter::<DstIpRuleConfigEntity, WanIpRuleConfig>::new(self.db.clone());
        let (writer, config) = (&writer, &config);
        txn_retry_loop!(self, |txn| async move {
            Self::ensure_flow_exists(txn, config.flow_id).await?;
            writer.upsert_inner(txn, config.clone(), true).await
        })
    }

    pub async fn checked_upsert_flow_rules(
        &self,
        mut configs: Vec<WanIpRuleConfig>,
    ) -> Result<Vec<Change<WanIpRuleConfig>>, DbError> {
        for config in &mut configs {
            self.validate_for_checked_write(config).await?;
        }
        let writer = StoreWriter::<DstIpRuleConfigEntity, WanIpRuleConfig>::new(self.db.clone());
        let (writer, configs) = (&writer, &configs);
        txn_retry_loop!(self, |txn| async move {
            for config in configs.iter() {
                Self::ensure_flow_exists(txn, config.flow_id).await?;
            }
            writer.upsert_many_inner(txn, configs, true).await
        })
    }

    /// Mirrors the validation sequence `impl_repository!` injects into
    /// `checked_upsert`. These checks are in-memory or same-table reads, so
    /// the row-level optimistic lock already closes their races; they stay
    /// outside the write txn.
    async fn validate_for_checked_write(
        &self,
        config: &mut WanIpRuleConfig,
    ) -> Result<(), DbError> {
        if let Err(error) = ValidatableConfig::validate(config) {
            return Err(DbError::Validation(error));
        }
        if let Err(error) = StoreValidator::<WanIpRuleConfig>::check_zone(self, config).await {
            return Err(DbError::Validation(error));
        }
        if let Err(error) = StoreValidator::<WanIpRuleConfig>::validate_cross(self, config).await {
            return Err(DbError::Validation(error));
        }
        Ok(())
    }

    /// Reads the owning flow inside the caller's write txn; `DEFAULT_FLOW_ID`
    /// is the implicit flow for seeded rules and has no `FlowConfig` row.
    /// A validation rejection maps to `UpsertErr::Database`: no retry, the
    /// txn rolls back and the error surfaces unchanged.
    async fn ensure_flow_exists(
        txn: &DatabaseTransaction,
        flow_id: FlowId,
    ) -> Result<(), UpsertErr> {
        if flow_id == DEFAULT_FLOW_ID {
            return Ok(());
        }
        let exists =
            FlowConfigEntity::find().filter(FlowConfigColumn::FlowId.eq(flow_id)).one(txn).await?;
        if exists.is_none() {
            return Err(UpsertErr::Database(DbError::Validation(
                ServiceConfigError::InvalidConfig {
                    reason: format!("flow {flow_id} does not exist"),
                },
            )));
        }
        Ok(())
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
impl landscape_common::database::validator::StoreValidator<WanIpRuleConfig>
    for DstIpRuleRepository
{
    async fn check_zone(
        &self,
        _config: &WanIpRuleConfig,
    ) -> Result<(), landscape_common::database::ServiceConfigError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        config: &mut WanIpRuleConfig,
    ) -> Result<(), landscape_common::database::ServiceConfigError> {
        if let Some(existing) = self
            .find_by_id(config.id)
            .await
            .map_err(|e| landscape_common::database::ServiceConfigError::internal(e))?
            && existing.flow_id != config.flow_id
        {
            return Err(landscape_common::domain::flow::DstIpRuleConfigError::CannotChangeFlow(
                config.id,
            )
            .into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod flow_existence_tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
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
        provider.dst_ip_rule_store().checked_upsert_flow_rule(rule.clone()).await.unwrap();

        let stored = provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(7));
    }

    #[tokio::test]
    async fn upsert_flow_rule_rejects_missing_flow() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = ip_rule(99);
        let result = provider.dst_ip_rule_store().checked_upsert_flow_rule(rule.clone()).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn default_flow_rule_succeeds_without_flow_config() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = ip_rule(landscape_common::domain::flow::DEFAULT_FLOW_ID);
        provider.dst_ip_rule_store().checked_upsert_flow_rule(rule.clone()).await.unwrap();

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
            provider.dst_ip_rule_store().checked_upsert_flow_rules(vec![good.clone(), bad]).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dst_ip_rule_store().find_by_id(good.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn moving_dst_ip_rule_across_flows_preserves_domain_error() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::domain::flow::DstIpRuleConfigError;

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert(flow(7)).await.unwrap();
        provider.flow_rule_store().upsert(flow(8)).await.unwrap();

        let mut rule =
            provider.dst_ip_rule_store().checked_upsert_flow_rule(ip_rule(7)).await.unwrap().new;
        let id = rule.id;
        rule.flow_id = 8;

        let result = provider.dst_ip_rule_store().checked_upsert_flow_rule(rule).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::DstIpRule(
                DstIpRuleConfigError::CannotChangeFlow(err_id)
            ))) if err_id == id
        ));
    }
}
