use landscape_common::database::FlowId;
use landscape_common::database::error::DbError;
use landscape_common::domain::dns::rule::{DnsRuleConfig, DnsRuleConfigError};
use landscape_common::domain::flow::{DEFAULT_FLOW_ID, FlowRuleConfigError};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
};

use crate::flow_rule::entity::{Column as FlowConfigColumn, FlowConfigEntity};
use crate::validator::{RepoValidator, reject};
use crate::{
    DBId,
    dns_rule::entity::{
        DnsRuleConfigActiveModel, DnsRuleConfigColumn, DnsRuleConfigEntity, DnsRuleConfigModel,
    },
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
    DnsRuleConfigModel,
    DnsRuleConfigEntity,
    DnsRuleConfigActiveModel,
    DnsRuleConfig,
    DBId
);

crate::impl_flow_store!(DNSRuleRepository, DnsRuleConfigModel, DnsRuleConfigEntity);

#[async_trait::async_trait]
impl RepoValidator<DnsRuleConfig> for DNSRuleRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &DnsRuleConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut DnsRuleConfig,
    ) -> Result<(), DbError> {
        if let Some(existing) =
            DnsRuleConfigEntity::find_by_id(config.id).one(txn).await.map_err(DbError::database)?
        {
            if existing.flow_id != config.flow_id {
                return Err(reject(DnsRuleConfigError::CannotChangeFlow(config.id)));
            }
            // Allow in-place edits of rules that already shared a priority before this check.
            if existing.index == config.index {
                return Ok(());
            }
        }

        let occupant = DnsRuleConfigEntity::find()
            .select_only()
            .column(DnsRuleConfigColumn::Id)
            .filter(DnsRuleConfigColumn::FlowId.eq(config.flow_id))
            .filter(DnsRuleConfigColumn::Index.eq(config.index))
            .filter(DnsRuleConfigColumn::Id.ne(config.id))
            .into_tuple::<DBId>()
            .one(txn)
            .await
            .map_err(DbError::database)?;
        if occupant.is_some() {
            return Err(reject(DnsRuleConfigError::IndexConflict {
                flow_id: config.flow_id,
                index: config.index,
            }));
        }
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &DnsRuleConfig,
    ) -> Result<(), DbError> {
        ensure_flow_exists(txn, config.flow_id).await
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::dns::rule::{
        DnsRuleConfig, DnsRuleConfigError, DomainConfig, DomainMatchType, FilterResult, RuleSource,
    };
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

    fn dns_rule(flow_id: FlowId) -> DnsRuleConfig {
        DnsRuleConfig {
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

    fn assert_index_conflict(error: DbError, expected_flow: FlowId, expected_index: u32) {
        assert!(
            matches!(
                error,
                DbError::Validation(ServiceConfigError::DnsRule(
                    DnsRuleConfigError::IndexConflict { flow_id, index }
                )) if (flow_id, index) == (expected_flow, expected_index)
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn priority_is_reserved_per_flow_even_when_disabled() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        db.flow_rule_store().insert_unchecked(flow(FlowId::MAX)).await.unwrap();
        let store = db.dns_rule_store();
        for (index, enabled, next_enabled) in
            [(0, true, true), (10000, true, false), (65535, false, true), (u32::MAX, false, false)]
        {
            let first = DnsRuleConfig { index, enable: enabled, ..dns_rule(0) };
            store.insert(first.clone()).await.unwrap();
            let next = DnsRuleConfig { index, enable: next_enabled, ..dns_rule(0) };
            assert_index_conflict(store.insert(next.clone()).await.unwrap_err(), 0, index);
            assert!(store.find_by_id(next.id).await.unwrap().is_none());
            assert!(store.find_by_id(first.id).await.unwrap().is_some());
            store.insert(DnsRuleConfig { flow_id: FlowId::MAX, ..next }).await.unwrap();
            let duplicate = DnsRuleConfig { index, ..dns_rule(FlowId::MAX) };
            assert_index_conflict(store.insert(duplicate).await.unwrap_err(), FlowId::MAX, index);
        }
        assert_eq!(store.list().await.unwrap().len(), 8);
    }

    #[tokio::test]
    async fn failed_priority_move_preserves_the_rule_and_its_version() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.dns_rule_store();
        let taken = store.insert(dns_rule(0)).await.unwrap().new;
        let old = store.insert(DnsRuleConfig { index: 1, ..dns_rule(0) }).await.unwrap().new;
        let mut edit = old.clone();
        edit.index = taken.index;
        edit.name = "renamed".into();
        assert_index_conflict(store.update(edit).await.unwrap_err(), 0, 0);
        let stored = store.find_by_id(old.id).await.unwrap().unwrap();
        assert_eq!(serde_json::json!(stored), serde_json::json!(old));
        store.delete_and_get(taken.id).await.unwrap().unwrap();
        store.insert(dns_rule(0)).await.unwrap();
    }

    #[tokio::test]
    async fn legacy_duplicates_can_be_edited_in_place_but_cannot_move_back() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.dns_rule_store();
        store.insert_unchecked(dns_rule(0)).await.unwrap();
        let mut rule = store.insert_unchecked(dns_rule(0)).await.unwrap().new;
        let stale = rule.clone();
        rule.name = "renamed".into();
        rule.source.push(RuleSource::Config(DomainConfig {
            match_type: DomainMatchType::Full,
            value: "test.example".into(),
        }));
        rule = store.update(rule).await.unwrap().new;
        assert!(matches!(store.update(stale).await, Err(DbError::Conflict)));
        for enable in [false, true] {
            rule.enable = enable;
            rule = store.update(rule).await.unwrap().new;
            assert_eq!(rule.enable, enable);
        }
        rule.index = 1;
        rule = store.update(rule).await.unwrap().new;
        rule.index = 0;
        assert_index_conflict(store.update(rule).await.unwrap_err(), 0, 0);
    }

    #[tokio::test]
    async fn priority_check_preserves_identity_and_flow_errors() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.dns_rule_store();
        let saved = store.insert(dns_rule(0)).await.unwrap().new;
        assert!(matches!(store.insert(saved).await, Err(DbError::Conflict)));
        assert!(matches!(
            store.update(dns_rule(0)).await,
            Err(DbError::Validation(ServiceConfigError::NotFound { .. }))
        ));
        let orphan = store.insert_unchecked(dns_rule(9)).await.unwrap().new;
        assert!(matches!(
            store.update(orphan).await,
            Err(DbError::Validation(ServiceConfigError::Flow(
                landscape_common::domain::flow::FlowRuleConfigError::FlowIdNotFound(9)
            )))
        ));
    }

    #[tokio::test]
    async fn duplicate_priority_rolls_back_the_whole_batch() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.dns_rule_store();
        let batch = vec![dns_rule(0), dns_rule(0)];
        assert_index_conflict(store.insert_many(batch).await.unwrap_err(), 0, 0);
        assert!(store.list().await.unwrap().is_empty());

        let saved = store.insert(dns_rule(0)).await.unwrap().new;
        let batch = vec![DnsRuleConfig { index: 1, ..dns_rule(0) }, dns_rule(0)];
        assert_index_conflict(store.insert_many(batch).await.unwrap_err(), 0, 0);
        assert_eq!(serde_json::json!(store.list().await.unwrap()), serde_json::json!([saved]));
    }

    #[tokio::test]
    async fn concurrent_inserts_across_wal_pools_claim_priority_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let a = LandscapeDBServiceProvider::file_test_db(&path).await.dns_rule_store();
        let b = LandscapeDBServiceProvider::file_test_db(&path).await.dns_rule_store();
        let (winner, error) = match tokio::join!(a.insert(dns_rule(0)), b.insert(dns_rule(0))) {
            (Ok(change), Err(error)) | (Err(error), Ok(change)) => (change.new.id, error),
            results => panic!("expected exactly one winner: {results:?}"),
        };
        assert_index_conflict(error, 0, 0);
        let stored = a.list().await.unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].id, winner);
    }

    #[tokio::test]
    async fn concurrent_batch_and_single_insert_across_wal_pools_are_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("batch.db");
        let a = LandscapeDBServiceProvider::file_test_db(&path).await.dns_rule_store();
        let b = LandscapeDBServiceProvider::file_test_db(&path).await.dns_rule_store();
        let prefix = DnsRuleConfig { index: 1, ..dns_rule(0) };
        let batch = vec![prefix.clone(), dns_rule(0)];
        let (single, batch) = tokio::join!(a.insert(dns_rule(0)), b.insert_many(batch));
        let rows = a.list().await.unwrap();
        let (winner, error) = match (single, batch) {
            (Ok(single), Err(error)) => {
                assert_eq!(rows.len(), 1);
                assert!(a.find_by_id(prefix.id).await.unwrap().is_none());
                (single.new.id, error)
            }
            (Err(error), Ok(batch)) => {
                assert_eq!(rows.len(), 2);
                assert!(a.find_by_id(prefix.id).await.unwrap().is_some());
                (batch[1].new.id, error)
            }
            results => panic!("expected exactly one winner: {results:?}"),
        };
        assert_index_conflict(error, 0, 0);
        assert_eq!(rows.iter().find(|row| row.index == 0).unwrap().id, winner);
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
        provider.dns_rule_store().insert(dns_rule(8)).await.unwrap();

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
