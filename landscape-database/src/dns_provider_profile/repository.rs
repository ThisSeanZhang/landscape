use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
use landscape_common::database::validator::StoreValidator;
use landscape_common::domain::dns::provider_profile::{
    DnsProviderProfile, DnsProviderProfileConfigError,
};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};

use super::entity::{
    Column, DnsProviderProfileActiveModel, DnsProviderProfileEntity, DnsProviderProfileModel,
};
use crate::DBId;
use crate::repository::Repository;

#[derive(Clone)]
pub struct DnsProviderProfileRepository {
    db: DatabaseConnection,
}

impl DnsProviderProfileRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn find_by_name(&self, name: &str) -> Result<Option<DnsProviderProfile>, DbError> {
        let model =
            DnsProviderProfileEntity::find().filter(Column::Name.eq(name)).one(self.db()).await?;
        Ok(model.map(Into::into))
    }
}

crate::impl_repository!(
    DnsProviderProfileRepository,
    DnsProviderProfileModel,
    DnsProviderProfileEntity,
    DnsProviderProfileActiveModel,
    DnsProviderProfile,
    DBId
);

#[async_trait::async_trait]
impl StoreValidator<DnsProviderProfile> for DnsProviderProfileRepository {
    async fn check_zone(&self, _config: &DnsProviderProfile) -> Result<(), ServiceConfigError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        config: &mut DnsProviderProfile,
    ) -> Result<(), ServiceConfigError> {
        config.name = config.name.trim().to_string();
        if let Some(existing) =
            self.find_by_name(&config.name).await.map_err(ServiceConfigError::internal)?
            && existing.id != config.id
        {
            return Err(DnsProviderProfileConfigError::NameConflict(config.name.clone()).into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::cert::order::DnsProviderConfig;
    use landscape_common::domain::dns::provider_profile::{
        DnsProviderProfile, DnsProviderProfileConfigError,
    };
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn cf_profile(name: &str) -> DnsProviderProfile {
        DnsProviderProfile {
            id: Uuid::new_v4(),
            name: name.to_string(),
            provider_config: DnsProviderConfig::Cloudflare { api_token: "tok".to_string() },
            remark: None,
            ddns_default_ttl: Some(120),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn checked_upsert_rejects_manual_provider_and_duplicate_names() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.dns_provider_profile_store();

        let mut manual = cf_profile("manual");
        manual.provider_config = DnsProviderConfig::Manual;
        assert!(matches!(
            store.checked_upsert(manual).await,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::ManualNotAllowed
            )))
        ));

        let saved = store.checked_upsert(cf_profile("  primary-cf  ")).await.unwrap().new;
        assert_eq!(saved.name, "primary-cf");

        assert!(matches!(
            store.checked_upsert(cf_profile("primary-cf")).await,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::NameConflict(_)
            )))
        ));
    }
}
