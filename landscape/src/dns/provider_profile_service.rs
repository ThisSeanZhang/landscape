use landscape_common::{
    database::controller::ConfigStoreController,
    domain::cert::order::DnsProviderConfig,
    domain::dns::provider_profile::{
        DnsProviderCredentialCheckRequest, DnsProviderCredentialCheckResult, DnsProviderProfile,
        DnsProviderProfileConfigError, DnsProviderProfileError, DnsProviderProfileServiceError,
    },
};
use landscape_database::{
    dns_provider_profile::repository::DnsProviderProfileRepository,
    provider::LandscapeDBServiceProvider,
};
use uuid::Uuid;

use crate::cert::dns_provider;

#[derive(Clone)]
pub struct DnsProviderProfileService {
    store: DnsProviderProfileRepository,
}

impl DnsProviderProfileService {
    pub async fn new(store: LandscapeDBServiceProvider) -> Self {
        Self { store: store.dns_provider_profile_store() }
    }

    pub async fn validate_credentials(
        &self,
        request: DnsProviderCredentialCheckRequest,
    ) -> Result<DnsProviderCredentialCheckResult, DnsProviderProfileError> {
        if matches!(&request.provider_config, DnsProviderConfig::Manual) {
            return Err(DnsProviderProfileConfigError::ManualNotAllowed.into());
        }

        dns_provider::validate_provider_credentials(&request.provider_config)
            .await
            .map_err(|e| DnsProviderProfileServiceError::CredentialError(e.to_string()))?;

        Ok(DnsProviderCredentialCheckResult {
            message: "DNS provider credentials validated successfully".to_string(),
        })
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for DnsProviderProfileService {
    type Id = Uuid;
    type Config = DnsProviderProfile;
    type Store = DnsProviderProfileRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }
}
