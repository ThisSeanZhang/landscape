use std::collections::HashSet;

use landscape_common::database::error::DbError;
use landscape_common::domain::cert::account::AccountStatus;
use landscape_common::domain::cert::order::{CertConfig, CertStatus, CertType};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, TransactionError,
    TransactionTrait,
};

use super::entity::{CertActiveModel, CertEntity, CertModel, Column};
use crate::DBId;

#[derive(Clone)]
pub struct CertRepository {
    db: DatabaseConnection,
}

pub struct SyncAccountHintTxResult {
    pub changed_cert_ids: Vec<DBId>,
    pub cancelled_cert_ids: Vec<DBId>,
}

impl CertRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn sync_account_status_hint_tx(
        &self,
        account_id: DBId,
        account_status: &AccountStatus,
        hint_prefix: &str,
    ) -> Result<SyncAccountHintTxResult, DbError> {
        let account_is_registered = matches!(account_status, AccountStatus::Registered);
        let hint = format!("{hint_prefix} {:?}", account_status);
        let hint_prefix = hint_prefix.to_string();
        let hint_opt = if account_is_registered { None } else { Some(hint) };

        self.db
            .transaction::<_, SyncAccountHintTxResult, DbError>(|txn| {
                let hint_prefix = hint_prefix.clone();
                let hint_opt = hint_opt.clone();
                Box::pin(async move {
                    let cert_models = CertEntity::find().all(txn).await?;
                    let mut changed_cert_ids = Vec::new();
                    let mut cancelled_cert_ids = HashSet::new();

                    for cert_model in cert_models {
                        let mut cert: CertConfig = cert_model.clone().into();
                        let CertType::Acme(acme) = &cert.cert_type else {
                            continue;
                        };
                        if acme.account_id != account_id {
                            continue;
                        }

                        let mut changed = false;
                        if let Some(hint) = &hint_opt {
                            if matches!(cert.status, CertStatus::Processing) {
                                cert.status = CertStatus::Cancelled;
                                cancelled_cert_ids.insert(cert.id);
                                changed = true;
                            }
                            if cert.status_message.as_deref() != Some(hint.as_str()) {
                                cert.status_message = Some(hint.clone());
                                changed = true;
                            }
                        } else if cert
                            .status_message
                            .as_deref()
                            .is_some_and(|m| m.starts_with(&hint_prefix))
                        {
                            cert.status_message = None;
                            changed = true;
                        }

                        if changed {
                            let active: CertActiveModel = cert.into();
                            active.update(txn).await?;
                            changed_cert_ids.push(cert_model.id);
                        }
                    }

                    Ok(SyncAccountHintTxResult {
                        changed_cert_ids,
                        cancelled_cert_ids: cancelled_cert_ids.into_iter().collect(),
                    })
                })
            })
            .await
            .map_err(|e| match e {
                TransactionError::Connection(db_err) => DbError::Database(db_err),
                TransactionError::Transaction(ld_err) => ld_err,
            })
    }
}

crate::impl_repository!(CertRepository, CertModel, CertEntity, CertActiveModel, CertConfig, DBId);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<CertConfig> for CertRepository {
    async fn check_zone(
        &self,
        _txn: &sea_orm::DatabaseTransaction,
        _config: &CertConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        config: &mut CertConfig,
    ) -> Result<(), DbError> {
        use crate::validator::reject;
        use landscape_common::domain::cert::CertConfigError;
        use landscape_common::domain::cert::order::normalize_cert_domains;

        if matches!(config.cert_type, CertType::Generated(_) | CertType::Acme(_)) {
            config.domains = normalize_cert_domains(&config.domains);
        }

        if let CertType::Acme(new_acme) = &config.cert_type
            && let Some(existing) =
                CertEntity::find_by_id(config.id).one(txn).await?.map(CertConfig::from)
            && let CertType::Acme(existing_acme) = &existing.cert_type
        {
            let has_valid_certificate = matches!(existing.status, CertStatus::Valid)
                && existing.certificate.as_deref().is_some_and(|pem| !pem.trim().is_empty());
            if existing_acme.account_id != new_acme.account_id && has_valid_certificate {
                return Err(reject(CertConfigError::AcmeAccountChangeRequiresRevocation));
            }
        }

        if config.for_api {
            let normalized_domains: HashSet<String> = config
                .domains
                .iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            if !normalized_domains.is_empty() {
                let other_api_certs: Vec<CertConfig> = CertEntity::find()
                    .filter(Column::ForApi.eq(true))
                    .filter(Column::Id.ne(config.id))
                    .all(txn)
                    .await?
                    .into_iter()
                    .map(Into::into)
                    .collect();
                let mut conflicts: HashSet<String> = HashSet::new();
                for cert in other_api_certs {
                    for domain in cert.domains {
                        let candidate = domain.trim().to_ascii_lowercase();
                        if normalized_domains.contains(&candidate) {
                            conflicts.insert(candidate);
                        }
                    }
                }
                if !conflicts.is_empty() {
                    let mut conflict_list: Vec<String> = conflicts.into_iter().collect();
                    conflict_list.sort_unstable();
                    return Err(reject(CertConfigError::ForApiDomainConflict(
                        conflict_list.join(", "),
                    )));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::cert::CertConfigError;
    use landscape_common::domain::cert::order::{
        AcmeCertConfig, CertConfig, CertStatus, CertType, ChallengeType, GeneratedCertConfig,
    };
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn generated_cert(domains: Vec<&str>, for_api: bool) -> CertConfig {
        CertConfig {
            id: Uuid::new_v4(),
            name: "gen".to_string(),
            domains: domains.into_iter().map(str::to_string).collect(),
            status: CertStatus::Pending,
            private_key: None,
            certificate: None,
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: None,
            cert_type: CertType::Generated(GeneratedCertConfig { validity_days: 365 }),
            for_api,
            for_gateway: false,
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn checked_upsert_validates_domains_and_for_api_conflicts() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.cert_store();

        assert!(matches!(
            store.checked_upsert(generated_cert(vec!["  "], false)).await,
            Err(DbError::Validation(ServiceConfigError::Cert(CertConfigError::EmptyDomains)))
        ));

        let saved = store
            .checked_upsert(generated_cert(vec!["  API.Example.com "], true))
            .await
            .unwrap()
            .new;
        assert_eq!(saved.domains, vec!["api.example.com"]);

        assert!(matches!(
            store.checked_upsert(generated_cert(vec!["api.example.com"], true)).await,
            Err(DbError::Validation(ServiceConfigError::Cert(
                CertConfigError::ForApiDomainConflict(_)
            )))
        ));
    }

    #[tokio::test]
    async fn valid_acme_cert_cannot_switch_account_without_revocation() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.cert_store();

        let cert = CertConfig {
            id: Uuid::new_v4(),
            name: "acme".to_string(),
            domains: vec!["example.com".to_string()],
            status: CertStatus::Valid,
            private_key: Some("KEY".to_string()),
            certificate: Some("CERT".to_string()),
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: None,
            cert_type: CertType::Acme(AcmeCertConfig {
                account_id: Uuid::new_v4(),
                challenge_type: ChallengeType::Http { port: 80 },
                key_type: Default::default(),
                acme_order_url: None,
                auto_renew: true,
                renew_before_days: 30,
            }),
            for_api: false,
            for_gateway: false,
            update_at: 0.0,
        };
        let mut saved = store.checked_upsert(cert).await.unwrap().new;
        if let CertType::Acme(acme) = &mut saved.cert_type {
            acme.account_id = Uuid::new_v4();
        }
        assert!(matches!(
            store.checked_upsert(saved).await,
            Err(DbError::Validation(ServiceConfigError::Cert(
                CertConfigError::AcmeAccountChangeRequiresRevocation
            )))
        ));
    }
}
