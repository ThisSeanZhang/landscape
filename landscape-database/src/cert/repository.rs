use std::collections::HashSet;

use landscape_common::database::error::DbError;
use landscape_common::database::repository::LandscapeDBStore;
use landscape_common::domain::cert::CertConfigError;
use landscape_common::domain::cert::account::AccountStatus;
use landscape_common::domain::cert::order::{CertConfig, CertStatus, CertType};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    IntoActiveModel, QueryFilter,
};

use super::entity::{CertActiveModel, CertEntity, CertModel, Column};
use crate::DBId;
use crate::repository::{TryFromModel, UpdateActiveModel};
use crate::validator::reject;
use crate::writer::{UpsertErr, txn_retry_loop};

#[derive(Clone)]
pub struct CertRepository {
    db: DatabaseConnection,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertTransitionReject {
    NotAcme,
    InvalidStatus(CertStatus),
}

#[derive(Clone, Debug)]
pub enum CertIssuanceOutcome {
    Issued {
        private_key: String,
        certificate: String,
        certificate_chain: Option<String>,
        issued_at: f64,
        expires_at: f64,
    },
    Cancelled {
        message: String,
    },
    Failed {
        message: String,
    },
}

impl CertRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Atomically verifies the certificate is an ACME cert in one of
    /// `allowed_statuses` and transitions it to `CertStatus::Processing`.
    pub async fn begin_processing(
        &self,
        id: DBId,
        allowed_statuses: &[CertStatus],
    ) -> Result<Result<CertConfig, CertTransitionReject>, DbError> {
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertEntity::find_by_id(id).one(txn).await? else {
                return Err(UpsertErr::Database(reject(CertConfigError::CertNotFound(id))));
            };
            let mut config = CertConfig::try_from_model(model.clone())?;
            if !matches!(config.cert_type, CertType::Acme(_)) {
                return Ok::<_, UpsertErr>(Err(CertTransitionReject::NotAcme));
            }
            if !allowed_statuses.contains(&config.status) {
                return Ok(Err(CertTransitionReject::InvalidStatus(config.status)));
            }

            config.status = CertStatus::Processing;
            config.status_message = None;
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok(Ok(CertConfig::try_from_model(saved)?))
        })
    }

    /// Atomically verifies the certificate is an ACME cert in `Processing`
    /// and transitions it to `Cancelled`.
    pub async fn cancel_processing(
        &self,
        id: DBId,
        message: String,
    ) -> Result<Result<CertConfig, CertTransitionReject>, DbError> {
        let message_ref = &message;
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertEntity::find_by_id(id).one(txn).await? else {
                return Err(UpsertErr::Database(reject(CertConfigError::CertNotFound(id))));
            };
            let mut config = CertConfig::try_from_model(model.clone())?;
            if !matches!(config.cert_type, CertType::Acme(_)) {
                return Ok::<_, UpsertErr>(Err(CertTransitionReject::NotAcme));
            }
            if !matches!(config.status, CertStatus::Processing) {
                return Ok(Err(CertTransitionReject::InvalidStatus(config.status)));
            }

            config.status = CertStatus::Cancelled;
            config.status_message = Some(message_ref.clone());
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok(Ok(CertConfig::try_from_model(saved)?))
        })
    }

    /// Phase 2 of background ACME issuance/renewal: re-reads the latest row in
    /// one transaction so deleted certs are never resurrected and concurrent
    /// non-status edits (e.g. `name`, `for_gateway`) are preserved.
    /// Returns `Ok(None)` if the cert was deleted or left `Processing` mid-flight.
    pub async fn finish_issuance(
        &self,
        id: DBId,
        outcome: CertIssuanceOutcome,
    ) -> Result<Option<CertConfig>, DbError> {
        let outcome_ref = &outcome;
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertEntity::find_by_id(id).one(txn).await? else {
                return Ok::<_, UpsertErr>(None);
            };
            let mut config = CertConfig::try_from_model(model.clone())?;
            if !matches!(config.status, CertStatus::Processing) {
                return Ok(None);
            }

            match outcome_ref {
                CertIssuanceOutcome::Issued {
                    private_key,
                    certificate,
                    certificate_chain,
                    issued_at,
                    expires_at,
                } => {
                    config.status = CertStatus::Valid;
                    config.status_message = None;
                    config.private_key = Some(private_key.clone());
                    config.certificate = Some(certificate.clone());
                    config.certificate_chain = certificate_chain.clone();
                    config.issued_at = Some(*issued_at);
                    config.expires_at = Some(*expires_at);
                }
                CertIssuanceOutcome::Cancelled { message } => {
                    config.status = CertStatus::Cancelled;
                    config.status_message = Some(message.clone());
                }
                CertIssuanceOutcome::Failed { message } => {
                    config.status = CertStatus::Invalid;
                    config.status_message = Some(message.clone());
                }
            }
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok(Some(CertConfig::try_from_model(saved)?))
        })
    }

    /// Phase 2 of ACME revocation: re-reads the latest row in one transaction
    /// and verifies the row is still `Valid` with the exact `expected_certificate`
    /// that was submitted to the CA, so a concurrently renewed certificate can
    /// never be wiped and a deleted cert is never resurrected.
    ///
    /// Returns `CertConfigError::CertNotFound` if the row was deleted, or
    /// `DbError::Conflict` if its status or certificate changed concurrently.
    pub async fn finish_revocation(
        &self,
        id: DBId,
        expected_certificate: &str,
        outcome: Result<(), String>,
    ) -> Result<CertConfig, DbError> {
        let outcome_ref = &outcome;
        txn_retry_loop!(self, |txn| async move {
            let Some(model) = CertEntity::find_by_id(id).one(txn).await? else {
                return Err(UpsertErr::Database(reject(CertConfigError::CertNotFound(id))));
            };
            let mut config = CertConfig::try_from_model(model.clone())?;
            if !matches!(config.status, CertStatus::Valid)
                || config.certificate.as_deref() != Some(expected_certificate)
            {
                return Err(UpsertErr::Conflict);
            }
            match outcome_ref {
                Ok(()) => {
                    config.status = CertStatus::Revoked;
                    config.private_key = None;
                    config.certificate = None;
                    config.certificate_chain = None;
                    config.status_message = None;
                }
                Err(message) => {
                    config.status_message = Some(message.clone());
                }
            }
            config.refresh_update_at();

            let mut active = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok::<_, UpsertErr>(CertConfig::try_from_model(saved)?)
        })
    }
}

/// When an ACME account leaves `Registered`, cancels any in-flight `Processing`
/// certificates bound to it inside the caller's write transaction, bumping
/// `update_at` on each cancelled row and returning their IDs.
pub(crate) async fn cancel_processing_certs_for_account_in_tx(
    txn: &DatabaseTransaction,
    account_id: DBId,
    account_status: &AccountStatus,
) -> Result<Vec<DBId>, DbError> {
    if matches!(account_status, AccountStatus::Registered) {
        return Ok(Vec::new());
    }

    let cert_models = CertEntity::find().all(txn).await.map_err(DbError::database)?;
    let mut cancelled_cert_ids = HashSet::new();

    for cert_model in cert_models {
        let mut cert: CertConfig = CertConfig::try_from_model(cert_model.clone())?;
        let CertType::Acme(acme) = &cert.cert_type else {
            continue;
        };
        if acme.account_id != account_id || !matches!(cert.status, CertStatus::Processing) {
            continue;
        }

        cert.status = CertStatus::Cancelled;
        cert.refresh_update_at();
        let active: CertActiveModel = cert.into();
        active.update(txn).await.map_err(DbError::database)?;
        cancelled_cert_ids.insert(cert_model.id);
    }

    Ok(cancelled_cert_ids.into_iter().collect())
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

    async fn normalize(
        &self,
        _links: &crate::wan_link::repository::WanLinkNames<'_>,
        config: &mut CertConfig,
    ) -> Result<(), DbError> {
        use landscape_common::domain::cert::order::normalize_cert_domains;

        if matches!(config.cert_type, CertType::Generated(_) | CertType::Acme(_)) {
            config.domains = normalize_cert_domains(&config.domains);
        }

        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        config: &mut CertConfig,
    ) -> Result<(), DbError> {
        if let CertType::Acme(new_acme) = &config.cert_type
            && let Some(existing) = CertEntity::find_by_id(config.id)
                .one(txn)
                .await
                .map_err(DbError::database)?
                .map(CertConfig::try_from_model)
                .transpose()?
            && let CertType::Acme(existing_acme) = &existing.cert_type
        {
            let has_valid_certificate = matches!(existing.status, CertStatus::Valid)
                && existing.certificate.as_deref().is_some_and(|pem| !pem.trim().is_empty());
            if existing_acme.account_id != new_acme.account_id && has_valid_certificate {
                return Err(reject(CertConfigError::AcmeAccountChangeRequiresRevocation));
            }
        }

        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        config: &CertConfig,
    ) -> Result<(), DbError> {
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
                    .await
                    .map_err(DbError::database)?
                    .into_iter()
                    .map(CertConfig::try_from_model)
                    .collect::<Result<Vec<_>, _>>()?;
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
    use landscape_common::database::store::InternalConfigStore;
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
    async fn insert_validates_domains_and_for_api_conflicts() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.cert_store();

        assert!(matches!(
            store.insert(generated_cert(vec!["  "], false)).await,
            Err(DbError::Validation(ServiceConfigError::Cert(CertConfigError::EmptyDomains)))
        ));

        let saved =
            store.insert(generated_cert(vec!["  API.Example.com "], true)).await.unwrap().new;
        assert_eq!(saved.domains, vec!["api.example.com"]);

        assert!(matches!(
            store.insert(generated_cert(vec!["api.example.com"], true)).await,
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
        let mut saved = store.insert(cert).await.unwrap().new;
        if let CertType::Acme(acme) = &mut saved.cert_type {
            acme.account_id = Uuid::new_v4();
        }
        assert!(matches!(
            store.update(saved).await,
            Err(DbError::Validation(ServiceConfigError::Cert(
                CertConfigError::AcmeAccountChangeRequiresRevocation
            )))
        ));
    }

    #[tokio::test]
    async fn finish_issuance_preserves_concurrent_edits_and_never_resurrects_deleted_cert() {
        use super::{CertIssuanceOutcome, CertTransitionReject};

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.cert_store();

        let cert = CertConfig {
            id: Uuid::new_v4(),
            name: "orig".to_string(),
            domains: vec!["example.com".to_string()],
            status: CertStatus::Pending,
            private_key: None,
            certificate: None,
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
        let saved = store.upsert_unchecked(cert).await.unwrap().new;

        // Claim Processing once; second claim is rejected
        let claimed =
            store.begin_processing(saved.id, &[CertStatus::Pending]).await.unwrap().unwrap();
        assert_eq!(claimed.status, CertStatus::Processing);
        assert_eq!(
            store.begin_processing(saved.id, &[CertStatus::Pending]).await.unwrap().unwrap_err(),
            CertTransitionReject::InvalidStatus(CertStatus::Processing)
        );

        // Concurrent rename while ACME issuance is in flight
        let mut renamed = claimed.clone();
        renamed.name = "renamed".to_string();
        store.upsert_unchecked(renamed).await.unwrap();

        let finished = store
            .finish_issuance(
                saved.id,
                CertIssuanceOutcome::Issued {
                    private_key: "KEY".to_string(),
                    certificate: "CERT".to_string(),
                    certificate_chain: None,
                    issued_at: 100.0,
                    expires_at: 200.0,
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(finished.name, "renamed");
        assert_eq!(finished.status, CertStatus::Valid);

        // Deleted cert during issuance must NOT be resurrected
        let cert2 = CertConfig {
            id: Uuid::new_v4(),
            status: CertStatus::Processing,
            ..finished.clone()
        };
        let saved2 = store.upsert_unchecked(cert2).await.unwrap().new;
        store.delete_and_get(saved2.id).await.unwrap();
        let after_delete = store
            .finish_issuance(saved2.id, CertIssuanceOutcome::Failed { message: "err".to_string() })
            .await
            .unwrap();
        assert!(after_delete.is_none());
        assert!(store.find_by_id(saved2.id).await.unwrap().is_none());

        // finish_revocation must return Conflict and not wipe a concurrently renewed certificate
        let mut renewed = finished.clone();
        renewed.certificate = Some("NEW-CERT".to_string());
        store.upsert_unchecked(renewed).await.unwrap();
        let stale_revoke = store.finish_revocation(finished.id, "CERT", Ok(())).await;
        assert!(matches!(stale_revoke, Err(DbError::Conflict)));
        let still_valid = store.find_by_id(finished.id).await.unwrap().unwrap();
        assert_eq!(still_valid.status, CertStatus::Valid);
        assert_eq!(still_valid.certificate.as_deref(), Some("NEW-CERT"));

        // Matching certificate revokes cleanly
        let revoked = store.finish_revocation(finished.id, "NEW-CERT", Ok(())).await.unwrap();
        assert_eq!(revoked.status, CertStatus::Revoked);
        assert!(revoked.certificate.is_none());

        // Deleted certificate returns CertNotFound
        assert!(matches!(
            store.finish_revocation(saved2.id, "CERT", Ok(())).await,
            Err(DbError::Validation(ServiceConfigError::Cert(CertConfigError::CertNotFound(_))))
        ));
    }
}
