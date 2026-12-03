use landscape_common::database::error::DbError;
use landscape_common::domain::cert::CertConfigError;
use landscape_common::domain::cert::account::CertAccountConfig;
use landscape_common::domain::cert::order::{CertConfig, CertStatus, CertType};
use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait};

use super::entity::{CertAccountActiveModel, CertAccountEntity, CertAccountModel};
use crate::DBId;
use crate::cert::entity::CertEntity;
use crate::validator::{RepoValidator, reject};

#[derive(Clone)]
pub struct CertAccountRepository {
    db: DatabaseConnection,
}

impl CertAccountRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

pub(crate) async fn ensure_no_active_certs_for_account<C: ConnectionTrait>(
    db: &C,
    account_id: DBId,
) -> Result<(), DbError> {
    let certs: Vec<CertConfig> =
        CertEntity::find().all(db).await?.into_iter().map(Into::into).collect();
    let mut blockers = Vec::new();

    for cert in certs {
        let CertType::Acme(acme) = &cert.cert_type else {
            continue;
        };
        if acme.account_id != account_id {
            continue;
        }
        if matches!(
            cert.status,
            CertStatus::Processing | CertStatus::Ready | CertStatus::Valid | CertStatus::Expired
        ) {
            blockers.push(format!("{}({:?})", cert.id, cert.status));
        }
    }

    if blockers.is_empty() {
        return Ok(());
    }

    blockers.sort_unstable();
    Err(reject(CertConfigError::AccountHasActiveCertificates(blockers.join(", "))))
}

crate::impl_repository!(
    CertAccountRepository,
    CertAccountModel,
    CertAccountEntity,
    CertAccountActiveModel,
    CertAccountConfig,
    DBId
);

#[async_trait::async_trait]
impl RepoValidator<CertAccountConfig> for CertAccountRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &CertAccountConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut CertAccountConfig,
    ) -> Result<(), DbError> {
        ensure_no_active_certs_for_account(txn, config.id).await
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &CertAccountConfig,
    ) -> Result<(), DbError> {
        ensure_no_active_certs_for_account(txn, old.id).await
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::cert::CertConfigError;
    use landscape_common::domain::cert::account::{CertAccountConfig, ProviderConfig};
    use landscape_common::domain::cert::order::{
        AcmeCertConfig, CertConfig, CertStatus, CertType, ChallengeType,
    };
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn account(id: Uuid) -> CertAccountConfig {
        CertAccountConfig {
            id,
            name: "le".to_string(),
            provider_config: ProviderConfig::LetsEncrypt,
            email: "ops@example.com".to_string(),
            use_staging: false,
            terms_agreed: true,
            account_private_key: None,
            acme_account_url: None,
            status: Default::default(),
            status_message: None,
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn update_and_delete_blocked_when_active_cert_references_account() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let accounts = provider.cert_account_store();
        let saved = accounts.checked_upsert(account(Uuid::new_v4())).await.unwrap().new;

        let cert = CertConfig {
            id: Uuid::new_v4(),
            name: "api-cert".to_string(),
            domains: vec!["example.com".to_string()],
            status: CertStatus::Valid,
            private_key: None,
            certificate: None,
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: None,
            cert_type: CertType::Acme(AcmeCertConfig {
                account_id: saved.id,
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
        provider.cert_store().upsert(cert.clone()).await.unwrap();

        let mut modified = saved.clone();
        modified.name = "renamed".to_string();
        assert!(matches!(
            accounts.checked_upsert(modified).await,
            Err(DbError::Validation(ServiceConfigError::Cert(
                CertConfigError::AccountHasActiveCertificates(_)
            )))
        ));

        assert!(matches!(
            accounts.delete_and_get(saved.id).await,
            Err(DbError::Validation(ServiceConfigError::Cert(
                CertConfigError::AccountHasActiveCertificates(_)
            )))
        ));

        provider.cert_store().delete_and_get(cert.id).await.unwrap();
        assert!(accounts.delete_and_get(saved.id).await.unwrap().is_some());
    }
}
