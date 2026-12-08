use base64::Engine;
use instant_acme::{Account, ExternalAccountKey, LetsEncrypt, NewAccount, ZeroSsl};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::domain::cert::account::{AccountStatus, CertAccountConfig, ProviderConfig};
use landscape_common::domain::cert::{CertConfigError, CertError, CertServiceError};
use landscape_database::cert_account::repository::{
    AccountCredentialsUpdate, AccountStatusSyncOutcome, AccountStatusUpdate, CertAccountRepository,
};
use landscape_database::provider::LandscapeDBServiceProvider;
use tracing;
use uuid::Uuid;

/// Check if an instant-acme error indicates the account does not exist on the server
fn is_account_not_exist_error(err: &instant_acme::Error) -> bool {
    if let instant_acme::Error::Api(problem) = err
        && let Some(ref t) = problem.r#type
    {
        return t == "urn:ietf:params:acme:error:accountDoesNotExist";
    }
    false
}

#[derive(Clone)]
pub struct CertAccountService {
    store: CertAccountRepository,
}

impl CertAccountService {
    pub async fn new(store_provider: LandscapeDBServiceProvider) -> Self {
        let store = store_provider.cert_account_store();
        let service = Self { store };

        // Startup cleanup: recover any accounts interrupted mid-transition
        let accounts = service.list().await.unwrap_or_else(|error| {
            tracing::warn!(%error, "reading accounts for startup cleanup failed");
            Vec::new()
        });
        for account in accounts {
            let recovery = match account.status {
                AccountStatus::Registering => {
                    tracing::warn!(
                        "Account {} was stuck in Registering status, resetting to Unregistered",
                        account.id
                    );
                    Some(AccountStatusUpdate {
                        status: AccountStatus::Unregistered,
                        status_message: None,
                        credentials: AccountCredentialsUpdate::Keep,
                    })
                }
                AccountStatus::Deactivating => {
                    tracing::warn!(
                        "Account {} was stuck in Deactivating status, resetting to Registered for verification",
                        account.id
                    );
                    Some(AccountStatusUpdate {
                        status: AccountStatus::Registered,
                        status_message: Some(
                            "ACME deactivation was interrupted; please verify account status"
                                .to_string(),
                        ),
                        credentials: AccountCredentialsUpdate::Keep,
                    })
                }
                _ => None,
            };

            if let Some(update) = recovery
                && let Err(error) = service.store.finish_status_transition(account.id, update).await
            {
                tracing::warn!(%error, account_id = %account.id, "failed to recover interrupted account state");
            }
        }

        service
    }

    async fn fail_in_flight_transition(&self, id: Uuid, message: String) {
        if let Err(err) = self
            .store
            .finish_status_transition(
                id,
                AccountStatusUpdate {
                    status: AccountStatus::Error,
                    status_message: Some(message),
                    credentials: AccountCredentialsUpdate::Keep,
                },
            )
            .await
        {
            tracing::warn!(%err, account_id = %id, "failed to record error status after interrupted transition");
        }
    }

    pub async fn register_account(&self, id: Uuid) -> Result<AccountStatusSyncOutcome, CertError> {
        // Phase 1: atomically validate and claim Unregistered | Error -> Registering
        let config = self.store.begin_register(id).await?.map_err(|status| {
            CertError::Service(CertServiceError::InvalidStatusTransition(format!("{status:?}")))
        })?;

        // Determine directory URL
        let directory_url = match &config.provider_config {
            ProviderConfig::LetsEncrypt => {
                if config.use_staging {
                    LetsEncrypt::Staging.url()
                } else {
                    LetsEncrypt::Production.url()
                }
            }
            ProviderConfig::ZeroSsl { .. } => ZeroSsl::Production.url(),
            #[cfg(feature = "e2e-acme")]
            ProviderConfig::E2e { directory_url } => directory_url.as_str(),
            // Cargo can enable landscape-common/e2e-acme without enabling the service feature.
            #[cfg(not(feature = "e2e-acme"))]
            #[allow(unreachable_patterns)]
            _ => {
                let msg = "ACME provider unavailable in this build".to_string();
                self.fail_in_flight_transition(id, msg.clone()).await;
                return Err(CertError::Service(CertServiceError::RegistrationFailed(msg)));
            }
        };

        // Build EAB if ZeroSSL
        let eab = match &config.provider_config {
            ProviderConfig::ZeroSsl { eab_kid, eab_hmac_key } => {
                let hmac_bytes = match base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(eab_hmac_key)
                {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        let msg = format!("Invalid EAB HMAC key: {e}");
                        self.fail_in_flight_transition(id, msg.clone()).await;
                        return Err(CertError::Service(CertServiceError::RegistrationFailed(msg)));
                    }
                };
                Some(ExternalAccountKey::new(eab_kid.clone(), &hmac_bytes))
            }
            _ => None,
        };

        // External ACME HTTP IO (no DB transaction held)
        let contact = [format!("mailto:{}", config.email)];
        let contact_refs: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();

        let builder = match Account::builder() {
            Ok(builder) => builder,
            Err(e) => {
                let msg = e.to_string();
                self.fail_in_flight_transition(id, msg.clone()).await;
                return Err(CertError::Service(CertServiceError::RegistrationFailed(msg)));
            }
        };

        let result = builder
            .create(
                &NewAccount {
                    contact: &contact_refs,
                    terms_of_service_agreed: config.terms_agreed,
                    only_return_existing: false,
                },
                directory_url.to_string(),
                eab.as_ref(),
            )
            .await;

        let update = match result {
            Ok((account, credentials)) => {
                let serialized_credentials = match serde_json::to_string(&credentials) {
                    Ok(s) => s,
                    Err(e) => {
                        let msg = format!("Failed to serialize credentials: {e}");
                        self.fail_in_flight_transition(id, msg.clone()).await;
                        return Err(CertError::Service(CertServiceError::RegistrationFailed(msg)));
                    }
                };
                tracing::info!("ACME account registered: {}", id);
                AccountStatusUpdate {
                    status: AccountStatus::Registered,
                    status_message: None,
                    credentials: AccountCredentialsUpdate::Set {
                        account_private_key: serialized_credentials,
                        acme_account_url: account.id().to_owned(),
                    },
                }
            }
            Err(e) => {
                tracing::error!("ACME registration failed for {}: {}", id, e);
                AccountStatusUpdate {
                    status: AccountStatus::Error,
                    status_message: Some(e.to_string()),
                    credentials: AccountCredentialsUpdate::Keep,
                }
            }
        };

        // Phase 2: atomically persist final account status + sync dependent cert hints
        Ok(self.store.finish_status_transition(id, update).await?)
    }

    pub async fn verify_account(&self, id: Uuid) -> Result<AccountStatusSyncOutcome, CertError> {
        let config = self.find_or_err(id).await?;

        // Only allow verification when Registered
        if !matches!(config.status, AccountStatus::Registered) {
            return Err(CertError::Service(CertServiceError::InvalidStatusTransition(format!(
                "{:?}",
                config.status
            ))));
        }

        let credentials_str = config.account_private_key.as_ref().ok_or_else(|| {
            CertError::Service(CertServiceError::VerificationFailed(
                "No credentials stored".to_string(),
            ))
        })?;

        let credentials: instant_acme::AccountCredentials = serde_json::from_str(credentials_str)
            .map_err(|e| {
            CertError::Service(CertServiceError::VerificationFailed(format!(
                "Failed to parse credentials: {e}"
            )))
        })?;

        let verify_result = async {
            let account = Account::builder()
                .map_err(|e| instant_acme::Error::Other(e.to_string().into()))?
                .from_credentials(credentials)
                .await?;
            let contact = format!("mailto:{}", config.email);
            account.update_contacts(&[&contact]).await
        }
        .await;

        let update = match verify_result {
            Ok(()) => {
                tracing::info!("ACME account {} verified successfully", id);
                AccountStatusUpdate {
                    status: AccountStatus::Registered,
                    status_message: None,
                    credentials: AccountCredentialsUpdate::Keep,
                }
            }
            Err(ref e) if is_account_not_exist_error(e) => {
                tracing::warn!("ACME account {} no longer exists on server", id);
                AccountStatusUpdate {
                    status: AccountStatus::Unregistered,
                    status_message: None,
                    credentials: AccountCredentialsUpdate::Clear,
                }
            }
            Err(e) => {
                tracing::error!("ACME account {} verification failed: {}", id, e);
                AccountStatusUpdate {
                    status: AccountStatus::Error,
                    status_message: Some(e.to_string()),
                    credentials: AccountCredentialsUpdate::Keep,
                }
            }
        };

        Ok(self.store.finish_status_transition(id, update).await?)
    }

    pub async fn deactivate_account(
        &self,
        id: Uuid,
    ) -> Result<AccountStatusSyncOutcome, CertError> {
        // Phase 1: atomically check Registered + no active certs -> Deactivating
        let config = self.store.begin_deactivate(id).await?.map_err(|status| {
            CertError::Service(CertServiceError::InvalidStatusTransition(format!("{status:?}")))
        })?;

        let credentials_str = match config.account_private_key.as_ref() {
            Some(s) => s,
            None => {
                let msg = "No credentials stored".to_string();
                self.fail_in_flight_transition(id, msg.clone()).await;
                return Err(CertError::Service(CertServiceError::DeactivationFailed(msg)));
            }
        };

        let credentials: instant_acme::AccountCredentials =
            match serde_json::from_str(credentials_str) {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!("Failed to parse credentials: {e}");
                    self.fail_in_flight_transition(id, msg.clone()).await;
                    return Err(CertError::Service(CertServiceError::DeactivationFailed(msg)));
                }
            };

        // External ACME HTTP IO (no DB transaction held)
        let deactivate_result = async {
            let account = Account::builder()
                .map_err(|e| instant_acme::Error::Other(e.to_string().into()))?
                .from_credentials(credentials)
                .await?;
            account.deactivate().await
        }
        .await;

        let update = match deactivate_result {
            Ok(()) => {
                tracing::info!("ACME account deactivated: {}", id);
                AccountStatusUpdate {
                    status: AccountStatus::Unregistered,
                    status_message: None,
                    credentials: AccountCredentialsUpdate::Clear,
                }
            }
            Err(ref e) if is_account_not_exist_error(e) => {
                // Account already gone on server — clean up locally
                tracing::warn!("ACME account {} not found on server, cleaning up locally", id);
                AccountStatusUpdate {
                    status: AccountStatus::Unregistered,
                    status_message: None,
                    credentials: AccountCredentialsUpdate::Clear,
                }
            }
            Err(e) => {
                tracing::error!("ACME deactivation failed for {}: {}", id, e);
                AccountStatusUpdate {
                    status: AccountStatus::Error,
                    status_message: Some(e.to_string()),
                    credentials: AccountCredentialsUpdate::Keep,
                }
            }
        };

        // Phase 2: atomically persist final account status + sync dependent cert hints
        Ok(self.store.finish_status_transition(id, update).await?)
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for CertAccountService {
    type Id = Uuid;
    type Config = CertAccountConfig;
    type Store = CertAccountRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        CertConfigError::AccountNotFound(id).into()
    }
}
