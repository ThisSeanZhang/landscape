use landscape_common::database::error::DbError;
use landscape_common::domain::dns::config::DnsUpstreamConfig;
use landscape_common::domain::dns::rule::DNSRuleConfig;
use sea_orm::{DatabaseConnection, EntityTrait};

use crate::dns_rule::entity::DNSRuleConfigEntity;
use crate::dns_upstream::entity::DnsUpstreamConfigEntity;
use crate::provider::LandscapeDBServiceProvider;
use crate::writer::{StoreWriter, UpsertErr, txn_retry_loop};

/// Composite transactional operations for DNS initialization.
#[derive(Clone)]
pub struct DnsSeedOps {
    db: DatabaseConnection,
}

impl DnsSeedOps {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Seeds the default DNS upstream and rule atomically in a single
    /// transaction if `dns_rules` is currently empty. Returns `Ok(true)` if
    /// seeded, `Ok(false)` if rules already exist.
    pub async fn seed_default_if_empty(
        &self,
        rule: DNSRuleConfig,
        upstream: DnsUpstreamConfig,
    ) -> Result<bool, DbError> {
        let rule_ref = &rule;
        let upstream_ref = &upstream;
        txn_retry_loop!(self, |txn| async move {
            if DNSRuleConfigEntity::find().one(txn).await?.is_some() {
                return Ok::<_, UpsertErr>(false);
            }
            StoreWriter::<DnsUpstreamConfigEntity, DnsUpstreamConfig>::write_unchecked_in_tx(
                txn,
                upstream_ref.clone(),
                crate::writer::InternalWriteMode::Upsert,
            )
            .await?;
            StoreWriter::<DNSRuleConfigEntity, DNSRuleConfig>::write_unchecked_in_tx(
                txn,
                rule_ref.clone(),
                crate::writer::InternalWriteMode::Upsert,
            )
            .await?;
            Ok(true)
        })
    }
}

impl LandscapeDBServiceProvider {
    pub fn dns_seed_ops(&self) -> DnsSeedOps {
        DnsSeedOps::new(self.database.clone())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::dns::gen_default_dns_rule_and_upstream;

    use crate::provider::LandscapeDBServiceProvider;

    #[tokio::test]
    async fn seed_default_if_empty_inserts_both_once_and_skips_when_non_empty() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let (rule, upstream) = gen_default_dns_rule_and_upstream();

        let seeded = provider.dns_seed_ops().seed_default_if_empty(rule, upstream).await.unwrap();
        assert!(seeded);
        assert_eq!(provider.dns_rule_store().list().await.unwrap().len(), 1);
        assert_eq!(provider.dns_upstream_config_store().list().await.unwrap().len(), 1);

        let (rule2, upstream2) = gen_default_dns_rule_and_upstream();
        let seeded_again =
            provider.dns_seed_ops().seed_default_if_empty(rule2, upstream2).await.unwrap();
        assert!(!seeded_again);
        assert_eq!(provider.dns_rule_store().list().await.unwrap().len(), 1);
        assert_eq!(provider.dns_upstream_config_store().list().await.unwrap().len(), 1);
    }
}
