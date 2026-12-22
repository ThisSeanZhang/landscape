use std::collections::HashSet;

use landscape_common::database::error::DbError;
use landscape_common::domain::flow::DstIpRuleConfigError;
use landscape_common::domain::flow::ip_mark::{
    FLOW_L4_MAX_RULES_PER_FLOW, WanIPRuleSource, WanIpRuleConfig,
};
use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};

use super::entity::{
    DstIpRuleConfigActiveModel, DstIpRuleConfigColumn, DstIpRuleConfigEntity, DstIpRuleConfigModel,
};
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

/// Ensures the post-upsert set of enabled rules on `candidate.flow_id` inside
/// the active write transaction `txn` does not exceed
/// `FLOW_L4_MAX_RULES_PER_FLOW` distinct `(protocol, start_port, end_port)`
/// entries. Returning `Err(DbError::Validation(_))` rolls back the single or
/// batch write transaction without retry.
async fn ensure_flow_port_rule_limit(
    txn: &DatabaseTransaction,
    candidate: &WanIpRuleConfig,
) -> Result<(), DbError> {
    if !candidate.enable
        || !candidate.source.iter().any(|src| matches!(src, WanIPRuleSource::Port(_)))
    {
        return Ok(());
    }
    let rows = DstIpRuleConfigEntity::find()
        .filter(DstIpRuleConfigColumn::FlowId.eq(candidate.flow_id))
        .filter(DstIpRuleConfigColumn::Enable.eq(true))
        .all(txn)
        .await
        .map_err(DbError::database)?;
    let mut unique_ports = HashSet::new();
    for row in rows {
        if row.id == candidate.id {
            continue;
        }
        use crate::repository::TryFromModel;
        let rule: WanIpRuleConfig = WanIpRuleConfig::try_from_model(row)?;
        for src in rule.source {
            if let WanIPRuleSource::Port(p) = src {
                unique_ports.insert((p.protocol, p.start_port, p.end_port));
            }
        }
    }
    for src in &candidate.source {
        if let WanIPRuleSource::Port(p) = src {
            unique_ports.insert((p.protocol, p.start_port, p.end_port));
        }
    }
    if unique_ports.len() > FLOW_L4_MAX_RULES_PER_FLOW {
        return Err(reject(DstIpRuleConfigError::FlowPortRuleLimitExceeded {
            flow_id: candidate.flow_id,
            count: unique_ports.len(),
            max: FLOW_L4_MAX_RULES_PER_FLOW,
        }));
    }
    Ok(())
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
        if let Some(existing) = DstIpRuleConfigEntity::find_by_id(config.id)
            .one(txn)
            .await
            .map_err(DbError::database)?
            && existing.flow_id != config.flow_id
        {
            return Err(reject(DstIpRuleConfigError::CannotChangeFlow(config.id)));
        }
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &WanIpRuleConfig,
    ) -> Result<(), DbError> {
        ensure_flow_exists(txn, config.flow_id).await?;
        ensure_flow_port_rule_limit(txn, config).await
    }
}

#[cfg(test)]
mod flow_existence_tests {
    use landscape_common::database::FlowId;
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::flow::DstIpRuleConfigError;
    use landscape_common::domain::flow::config::FlowConfig;
    use landscape_common::domain::flow::ip_mark::WanIpRuleConfig;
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

    fn ip_rule(flow_id: FlowId) -> WanIpRuleConfig {
        WanIpRuleConfig {
            id: Uuid::new_v4(),
            name: None,
            index: 0,
            enable: true,
            mark: Default::default(),
            qos: None,
            source: vec![],
            remark: String::new(),
            flow_id,
            override_dns: false,
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn qos_round_trips_through_storage() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();

        let mut rule = ip_rule(7);
        rule.qos = Some(QosClass::Voice);
        provider.dst_ip_rule_store().insert(rule.clone()).await.unwrap();
        let stored = provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap().unwrap();
        assert_eq!(stored.qos, Some(QosClass::Voice));

        // Unset must persist as NULL and decode back to None, not to the
        // default class (BestEffort).
        let mut plain = ip_rule(7);
        plain.index = 1;
        provider.dst_ip_rule_store().insert(plain.clone()).await.unwrap();
        let stored = provider.dst_ip_rule_store().find_by_id(plain.id).await.unwrap().unwrap();
        assert_eq!(stored.qos, None);
    }

    #[tokio::test]
    async fn insert_flow_rule_succeeds_when_flow_exists() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();

        let rule = ip_rule(7);
        provider.dst_ip_rule_store().insert(rule.clone()).await.unwrap();

        let stored = provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(7));
    }

    #[tokio::test]
    async fn insert_flow_rule_rejects_missing_flow() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = ip_rule(99);
        let result = provider.dst_ip_rule_store().insert(rule.clone()).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn default_flow_rule_succeeds_without_flow_config() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        let rule = ip_rule(landscape_common::domain::flow::DEFAULT_FLOW_ID);
        provider.dst_ip_rule_store().insert(rule.clone()).await.unwrap();

        let stored = provider.dst_ip_rule_store().find_by_id(rule.id).await.unwrap();
        assert_eq!(stored.map(|rule| rule.flow_id), Some(0));
    }

    #[tokio::test]
    async fn batch_insert_rejects_all_when_any_flow_missing() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();

        let good = ip_rule(7);
        let bad = ip_rule(99);
        let result = provider.dst_ip_rule_store().insert_many(vec![good.clone(), bad]).await;

        assert!(matches!(result, Err(DbError::Validation(_))));
        assert!(provider.dst_ip_rule_store().find_by_id(good.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn moving_dst_ip_rule_across_flows_preserves_domain_error() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.flow_rule_store().upsert_unchecked(flow(7)).await.unwrap();
        provider.flow_rule_store().upsert_unchecked(flow(8)).await.unwrap();

        let mut rule = provider.dst_ip_rule_store().insert(ip_rule(7)).await.unwrap().new;
        let id = rule.id;
        rule.flow_id = 8;

        let result = provider.dst_ip_rule_store().update(rule).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::DstIpRule(
                DstIpRuleConfigError::CannotChangeFlow(err_id)
            ))) if err_id == id
        ));
    }

    #[tokio::test]
    async fn insert_flow_rule_rejects_more_than_32_enabled_port_rules_and_rolls_back() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::domain::flow::DstIpRuleConfigError;
        use landscape_common::domain::flow::ip_mark::{
            FLOW_L4_MAX_RULES_PER_FLOW, L4ProtoMatch, PortRuleConfig, WanIPRuleSource,
        };

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.dst_ip_rule_store();

        let make_ports = |start: u16, count: usize| {
            (start..start + count as u16)
                .map(|p| {
                    WanIPRuleSource::Port(PortRuleConfig {
                        protocol: L4ProtoMatch::Tcp,
                        start_port: p,
                        end_port: p,
                    })
                })
                .collect::<Vec<_>>()
        };

        // Seed 30 enabled port rules on default flow 0.
        let mut r1 = ip_rule(0);
        r1.index = 10;
        r1.source = make_ports(1000, 30);
        store.insert(r1.clone()).await.unwrap();

        // Disabled rules with extra ports do not count toward the active 32-slot limit.
        let mut r_disabled = ip_rule(0);
        r_disabled.index = 15;
        r_disabled.enable = false;
        r_disabled.source = make_ports(5000, 10);
        let r_disabled = store.insert(r_disabled).await.unwrap().new;

        // Adding 2 new ports + 1 duplicate of an existing port reaches exactly 32 distinct -> OK.
        let mut r2 = ip_rule(0);
        r2.index = 20;
        r2.source = make_ports(1030, 2);
        r2.source.push(WanIPRuleSource::Port(PortRuleConfig {
            protocol: L4ProtoMatch::Tcp,
            start_port: 1000,
            end_port: 1000,
        }));
        assert_eq!(FLOW_L4_MAX_RULES_PER_FLOW, 32);
        let mut r2 = store.insert(r2).await.unwrap().new;

        // Updating r2 in place without increasing total distinct ports must not self-collide.
        r2.remark = "updated-remark".to_string();
        let r2 = store.update(r2).await.unwrap().new;
        assert_eq!(r2.remark, "updated-remark");

        // Enabling r_disabled (which carries 10 extra ports) must be rejected and rolled back.
        let mut enable_attempt = r_disabled.clone();
        enable_attempt.enable = true;
        let enable_res = store.update(enable_attempt).await;
        assert!(matches!(
            enable_res,
            Err(DbError::Validation(ServiceConfigError::DstIpRule(
                DstIpRuleConfigError::FlowPortRuleLimitExceeded { flow_id: 0, count: 42, max: 32 }
            )))
        ));
        assert!(!store.find_by_id(r_disabled.id).await.unwrap().unwrap().enable);

        // Adding a 33rd distinct enabled port rule must fail validation and roll back cleanly.
        let mut r3 = ip_rule(0);
        r3.index = 30;
        r3.source = make_ports(2000, 1);
        let res = store.insert(r3.clone()).await;
        assert!(matches!(
            res,
            Err(DbError::Validation(ServiceConfigError::DstIpRule(
                DstIpRuleConfigError::FlowPortRuleLimitExceeded { flow_id: 0, count: 33, max: 32 }
            )))
        ));
        assert!(store.find_by_id(r3.id).await.unwrap().is_none());

        // Batch insert that would exceed 32 distinct ports must roll back the entire batch.
        let mut b1 = ip_rule(0);
        b1.index = 40;
        b1.source = make_ports(1000, 1); // duplicate, harmless alone
        let mut b2 = ip_rule(0);
        b2.index = 41;
        b2.source = make_ports(3000, 1); // pushes distinct count to 33
        let batch_res = store.insert_many(vec![b1.clone(), b2.clone()]).await;
        assert!(matches!(
            batch_res,
            Err(DbError::Validation(ServiceConfigError::DstIpRule(
                DstIpRuleConfigError::FlowPortRuleLimitExceeded { flow_id: 0, count: 33, max: 32 }
            )))
        ));
        assert!(store.find_by_id(b1.id).await.unwrap().is_none());
        assert!(store.find_by_id(b2.id).await.unwrap().is_none());
    }
}
