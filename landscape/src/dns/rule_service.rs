use std::collections::HashMap;

use landscape_common::{
    database::controller::{ConfigStoreController, ConfigStoreFlowController},
    database::error::DbError,
    database::store::Change,
    domain::dns::rule::{DNSRuleConfig, DnsRuleConfigError},
    event::dns::DnsEvent,
};
use landscape_database::{
    dns_rule::repository::DNSRuleRepository, provider::LandscapeDBServiceProvider,
};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Clone)]
pub struct DNSRuleService {
    store: DNSRuleRepository,
    dns_events_tx: mpsc::Sender<DnsEvent>,
}

impl DNSRuleService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        dns_events_tx: mpsc::Sender<DnsEvent>,
    ) -> Result<Self, DbError> {
        let store = store_provider.dns_rule_store();
        let (rule, upstream) = landscape_common::domain::dns::gen_default_dns_rule_and_upstream();
        store_provider.dns_seed_ops().seed_default_if_empty(rule, upstream).await?;

        Ok(Self { store, dns_events_tx })
    }

    pub async fn get_flow_hashmap(&self) -> Result<HashMap<u32, Vec<DNSRuleConfig>>, DbError> {
        let rules = self.list().await?;

        let mut groups: HashMap<u32, Vec<DNSRuleConfig>> = HashMap::new();
        for rule in rules.into_iter() {
            groups.entry(rule.flow_id).or_default().push(rule);
        }

        Ok(groups)
    }
}

#[async_trait::async_trait]
impl ConfigStoreFlowController for DNSRuleService {}

#[async_trait::async_trait]
impl ConfigStoreController for DNSRuleService {
    type Id = Uuid;

    type Config = DNSRuleConfig;

    type Store = DNSRuleRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        DnsRuleConfigError::NotFound(id).into()
    }

    async fn notify_changed(&self, changes: Vec<Change<Self::Config>>) {
        let flow_id = (changes.len() == 1).then(|| changes[0].new.flow_id);
        let _ = self.dns_events_tx.send(DnsEvent::RulesChanged { flow_id }).await;
    }

    async fn notify_deleted(&self, old: Self::Config) {
        let _ =
            self.dns_events_tx.send(DnsEvent::RulesChanged { flow_id: Some(old.flow_id) }).await;
    }
}
