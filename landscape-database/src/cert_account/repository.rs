use landscape_common::database::error::DbError;
use landscape_common::database::repository::LandscapeDBStore;
use landscape_common::domain::cert::CertConfigError;
use landscape_common::domain::cert::account::{AccountStatus, CertAccountConfig};
use landscape_common::domain::cert::order::{CertConfig, CertStatus, CertType};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    IntoActiveModel,
};

use super::entity::{CertAccountActiveModel, CertAccountEntity, CertAccountModel};
use crate::DBId;
use crate::cert::entity::CertEntity;
use crate::cert::repository::cancel_processing_certs_for_account_in_tx;
use crate::repository::{TryFromModel, UpdateActiveModel};
use crate::validator::{RepoValidator, reject};
use crate::writer::{UpsertErr, txn_retry_loop};

#[derive(Clone)]
pub struct CertAccountRepository {
    db: DatabaseConnection,
}

#[derive(Clone, Debug)]
pub enum AccountCredentialsUpdate {
    Keep,
    Set { account_private_key: String, acme_account_url: String },
    Clear,
}

#[derive(Clone, Debug)]
pub struct AccountStatusUpdate {
    pub status: AccountStatus,
    pub status_message: Option<String>,
    pub credentials: AccountCredentialsUpdate,
}

pub struct AccountStatusSyncOutcome {
    pub account: CertAccountConfig,
    pub cancelled_cert_ids: Vec<DBId>,
}

impl CertAccountRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Phase 1 of ACME registration: atomically validates the account and
    /// transitions `Unregistered | Error -> Registering` inside one write
    /// transaction. Returns `Ok(Err(current_status))` if the current status
    /// does not allow starting registration.
    pub async fn begin_register(
        &self,
        id: DBId,
    ) -> Result<Result<CertAccountConfig, AccountStatus>, DbError> {
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertAccountEntity::find_by_id(id).one(txn).await? else {
                return Err(UpsertErr::Database(reject(CertConfigError::AccountNotFound(id))));
            };
            let mut config: CertAccountConfig = CertAccountConfig::try_from_model(model.clone())?;
            if !matches!(config.status, AccountStatus::Unregistered | AccountStatus::Error) {
                return Ok::<_, UpsertErr>(Err(config.status));
            }
            config.validate_pure().map_err(|e| UpsertErr::Database(reject(e)))?;

            config.status = AccountStatus::Registering;
            config.status_message = None;
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok(Ok(CertAccountConfig::try_from_model(saved)?))
        })
    }

    /// Phase 1 of ACME deactivation: atomically checks that the account is
    /// `Registered`, verifies no active/renewable certificates reference it,
    /// and transitions `Registered -> Deactivating` in a single transaction.
    /// Returns `Ok(Err(current_status))` if the account is not `Registered`.
    pub async fn begin_deactivate(
        &self,
        id: DBId,
    ) -> Result<Result<CertAccountConfig, AccountStatus>, DbError> {
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertAccountEntity::find_by_id(id).one(txn).await? else {
                return Err(UpsertErr::Database(reject(CertConfigError::AccountNotFound(id))));
            };
            let mut config: CertAccountConfig = CertAccountConfig::try_from_model(model.clone())?;
            if !matches!(config.status, AccountStatus::Registered) {
                return Ok::<_, UpsertErr>(Err(config.status));
            }

            ensure_no_active_certs_for_account(txn, id).await?;

            config.status = AccountStatus::Deactivating;
            config.status_message = None;
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok(Ok(CertAccountConfig::try_from_model(saved)?))
        })
    }

    /// Phase 2 of ACME account lifecycle (`register` / `verify` / `deactivate` /
    /// startup recovery): re-reads the latest account row in a write
    /// transaction, applies only status/credential updates (preserving any
    /// concurrent edits to non-status fields), and cancels dependent in-flight
    /// `Processing` certificates atomically in the same transaction.
    pub async fn finish_status_transition(
        &self,
        id: DBId,
        update: AccountStatusUpdate,
    ) -> Result<AccountStatusSyncOutcome, DbError> {
        let update_ref = &update;
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertAccountEntity::find_by_id(id).one(txn).await? else {
                return Err(UpsertErr::Database(reject(CertConfigError::AccountNotFound(id))));
            };
            let mut config: CertAccountConfig = CertAccountConfig::try_from_model(model.clone())?;
            config.status = update_ref.status.clone();
            config.status_message = update_ref.status_message.clone();
            match &update_ref.credentials {
                AccountCredentialsUpdate::Keep => {}
                AccountCredentialsUpdate::Set { account_private_key, acme_account_url } => {
                    config.account_private_key = Some(account_private_key.clone());
                    config.acme_account_url = Some(acme_account_url.clone());
                }
                AccountCredentialsUpdate::Clear => {
                    config.account_private_key = None;
                    config.acme_account_url = None;
                }
            }
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved: CertAccountConfig =
                CertAccountConfig::try_from_model(active.update(txn).await?)?;

            let cancelled_cert_ids =
                cancel_processing_certs_for_account_in_tx(txn, id, &saved.status).await?;

            Ok::<_, UpsertErr>(AccountStatusSyncOutcome { account: saved, cancelled_cert_ids })
        })
    }
}

pub(crate) async fn ensure_no_active_certs_for_account<C: ConnectionTrait>(
    db: &C,
    account_id: DBId,
) -> Result<(), DbError> {
    let certs: Vec<CertConfig> = CertEntity::find()
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(CertConfig::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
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
    use landscape_common::database::store::InternalConfigStore;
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
        let saved = accounts.insert(account(Uuid::new_v4())).await.unwrap().new;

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
        provider.cert_store().upsert_unchecked(cert.clone()).await.unwrap();

        let mut modified = saved.clone();
        modified.name = "renamed".to_string();
        assert!(matches!(
            accounts.update(modified).await,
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

    #[tokio::test]
    async fn begin_register_prevents_reentry_and_finish_syncs_certs_atomically() {
        use super::{AccountCredentialsUpdate, AccountStatusUpdate};
        use landscape_common::database::repository::LandscapeDBStore;
        use landscape_common::domain::cert::account::AccountStatus;

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let accounts = provider.cert_account_store();
        let certs = provider.cert_store();

        let saved_account = accounts.insert(account(Uuid::new_v4())).await.unwrap().new;
        let processing_cert = CertConfig {
            id: Uuid::new_v4(),
            name: "acme-cert".to_string(),
            domains: vec!["example.com".to_string()],
            status: CertStatus::Processing,
            private_key: None,
            certificate: None,
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: None,
            cert_type: CertType::Acme(AcmeCertConfig {
                account_id: saved_account.id,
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
        let saved_cert = certs.upsert_unchecked(processing_cert).await.unwrap().new;

        let pending_cert = CertConfig {
            id: Uuid::new_v4(),
            name: "pending-cert".to_string(),
            domains: vec!["pending.example.com".to_string()],
            status: CertStatus::Pending,
            private_key: None,
            certificate: None,
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: Some("dns challenge failed".to_string()),
            cert_type: CertType::Acme(AcmeCertConfig {
                account_id: saved_account.id,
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
        let saved_pending_cert = certs.upsert_unchecked(pending_cert).await.unwrap().new;

        // Phase 1: first begin_register succeeds, second sees Registering
        let claimed = accounts.begin_register(saved_account.id).await.unwrap().unwrap();
        assert_eq!(claimed.status, AccountStatus::Registering);
        assert!(claimed.get_update_at() > saved_account.get_update_at());

        let reentry = accounts.begin_register(saved_account.id).await.unwrap();
        assert_eq!(reentry.unwrap_err(), AccountStatus::Registering);

        // Simulate a concurrent non-status edit while HTTP is in flight
        let mut renamed = claimed.clone();
        renamed.name = "renamed-in-flight".to_string();
        accounts.upsert_unchecked(renamed).await.unwrap();

        // Phase 2: finish with Error atomically updates account (preserving name),
        // cancels dependent Processing cert, and leaves non-Processing cert untouched
        let outcome = accounts
            .finish_status_transition(
                saved_account.id,
                AccountStatusUpdate {
                    status: AccountStatus::Error,
                    status_message: Some("acme down".to_string()),
                    credentials: AccountCredentialsUpdate::Keep,
                },
            )
            .await
            .unwrap();

        assert_eq!(outcome.account.status, AccountStatus::Error);
        assert_eq!(outcome.account.name, "renamed-in-flight");
        assert_eq!(outcome.cancelled_cert_ids, vec![saved_cert.id]);

        let updated_cert = certs.find_by_id(saved_cert.id).await.unwrap().unwrap();
        assert!(matches!(updated_cert.status, CertStatus::Cancelled));
        assert!(updated_cert.status_message.is_none());
        assert!(updated_cert.get_update_at() > saved_cert.get_update_at());

        let untouched_pending = certs.find_by_id(saved_pending_cert.id).await.unwrap().unwrap();
        assert!(matches!(untouched_pending.status, CertStatus::Pending));
        assert_eq!(untouched_pending.status_message.as_deref(), Some("dns challenge failed"));
        assert_eq!(untouched_pending.get_update_at(), saved_pending_cert.get_update_at());
    }

    #[tokio::test]
    async fn begin_deactivate_blocks_on_active_cert_and_prevents_reentry() {
        use landscape_common::domain::cert::account::AccountStatus;

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let accounts = provider.cert_account_store();
        let certs = provider.cert_store();

        let mut acc = account(Uuid::new_v4());
        acc.status = AccountStatus::Registered;
        let saved_account = accounts.upsert_unchecked(acc).await.unwrap().new;

        let active_cert = CertConfig {
            id: Uuid::new_v4(),
            name: "valid-cert".to_string(),
            domains: vec!["example.com".to_string()],
            status: CertStatus::Valid,
            private_key: None,
            certificate: None,
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: None,
            cert_type: CertType::Acme(AcmeCertConfig {
                account_id: saved_account.id,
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
        let saved_cert = certs.upsert_unchecked(active_cert).await.unwrap().new;

        // Blocked while an active cert references the account
        assert!(matches!(
            accounts.begin_deactivate(saved_account.id).await,
            Err(DbError::Validation(ServiceConfigError::Cert(
                CertConfigError::AccountHasActiveCertificates(_)
            )))
        ));

        // After removing the active cert, begin_deactivate succeeds once and blocks reentry
        certs.delete_and_get(saved_cert.id).await.unwrap();
        let deactivating = accounts.begin_deactivate(saved_account.id).await.unwrap().unwrap();
        assert_eq!(deactivating.status, AccountStatus::Deactivating);

        let reentry = accounts.begin_deactivate(saved_account.id).await.unwrap();
        assert_eq!(reentry.unwrap_err(), AccountStatus::Deactivating);
    }
}
