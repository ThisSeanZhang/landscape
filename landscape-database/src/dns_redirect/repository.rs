use landscape_common::domain::dns::redirect::DNSRedirectRule;
use sea_orm::DatabaseConnection;

use crate::{
    DBId,
    dns_redirect::entity::{
        DNSRedirectRuleConfigActiveModel, DNSRedirectRuleConfigEntity, DNSRedirectRuleConfigModel,
    },
};

#[derive(Clone)]
pub struct DNSRedirectRuleRepository {
    db: DatabaseConnection,
}

impl DNSRedirectRuleRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    DNSRedirectRuleRepository,
    DNSRedirectRuleConfigModel,
    DNSRedirectRuleConfigEntity,
    DNSRedirectRuleConfigActiveModel,
    DNSRedirectRule,
    DBId
);

crate::impl_flow_store!(
    DNSRedirectRuleRepository,
    DNSRedirectRuleConfigModel,
    DNSRedirectRuleConfigEntity
);

crate::impl_trivial_validator!(DNSRedirectRuleRepository, DNSRedirectRule);
