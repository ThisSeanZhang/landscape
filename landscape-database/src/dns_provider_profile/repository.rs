use landscape_common::database::error::DbError;
use landscape_common::domain::cert::order::{CertConfig, CertType, ChallengeType};
use landscape_common::domain::dns::provider_profile::{
    DnsProviderProfile, DnsProviderProfileConfigError,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
};

use super::entity::{
    Column, DnsProviderProfileActiveModel, DnsProviderProfileEntity, DnsProviderProfileModel,
};
use crate::DBId;
use crate::cert::entity::CertEntity;
use crate::ddns::entity::{Column as DdnsColumn, DdnsJobEntity};
use crate::validator::{RepoValidator, reject};

#[derive(Clone)]
pub struct DnsProviderProfileRepository {
    db: DatabaseConnection,
}

impl DnsProviderProfileRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn find_by_name(&self, name: &str) -> Result<Option<DnsProviderProfile>, DbError> {
        find_by_name_in(&self.db, name).await
    }
}

async fn find_by_name_in<C: ConnectionTrait>(
    db: &C,
    name: &str,
) -> Result<Option<DnsProviderProfile>, DbError> {
    use crate::repository::TryFromModel;
    let model = DnsProviderProfileEntity::find()
        .filter(Column::Name.eq(name))
        .one(db)
        .await
        .map_err(DbError::database)?;
    model.map(DnsProviderProfile::try_from_model).transpose()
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
impl RepoValidator<DnsProviderProfile> for DnsProviderProfileRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &DnsProviderProfile,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn normalize(
        &self,
        _links: &crate::wan_link::repository::WanLinkNames<'_>,
        config: &mut DnsProviderProfile,
    ) -> Result<(), DbError> {
        config.name = config.name.trim().to_string();
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &DnsProviderProfile,
    ) -> Result<(), DbError> {
        if let Some(existing) = find_by_name_in(txn, &config.name).await?
            && existing.id != config.id
        {
            return Err(reject(DnsProviderProfileConfigError::NameConflict(config.name.clone())));
        }
        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &DnsProviderProfile,
    ) -> Result<(), DbError> {
        let ddns_refs: Vec<String> = DdnsJobEntity::find()
            .filter(DdnsColumn::ProviderProfileId.eq(old.id))
            .all(txn)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(|job| job.name)
            .collect();
        if !ddns_refs.is_empty() {
            return Err(reject(DnsProviderProfileConfigError::InUseByDdns(ddns_refs.join(", "))));
        }

        use crate::repository::TryFromModel;
        let cert_refs: Vec<String> = CertEntity::find()
            .all(txn)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(CertConfig::try_from_model)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|cert| {
                matches!(
                    &cert.cert_type,
                    CertType::Acme(acme)
                        if matches!(
                            &acme.challenge_type,
                            ChallengeType::Dns { provider_profile_id } if *provider_profile_id == old.id
                        )
                )
            })
            .map(|cert| cert.name)
            .collect();
        if !cert_refs.is_empty() {
            return Err(reject(DnsProviderProfileConfigError::InUseByCerts(cert_refs.join(", "))));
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
    use landscape_common::domain::cert::order::{
        AcmeCertConfig, CertConfig, CertType, ChallengeType, DnsProviderConfig,
    };
    use landscape_common::domain::ddns::{DdnsJob, DdnsRecordConfig};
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
    async fn insert_rejects_manual_provider_and_duplicate_names() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.dns_provider_profile_store();

        let mut manual = cf_profile("manual");
        manual.provider_config = DnsProviderConfig::Manual;
        assert!(matches!(
            store.insert(manual).await,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::ManualNotAllowed
            )))
        ));

        let saved = store.insert(cf_profile("  primary-cf  ")).await.unwrap().new;
        assert_eq!(saved.name, "primary-cf");

        assert!(matches!(
            store.insert(cf_profile("primary-cf")).await,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::NameConflict(_)
            )))
        ));

        // Intra-batch cross-row conflict must reject the second item and roll back the first.
        let result =
            store.insert_many(vec![cf_profile("batch-dup"), cf_profile("  batch-dup ")]).await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::NameConflict(_)
            )))
        ));
        assert!(store.find_by_name("batch-dup").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn delete_rejects_profile_referenced_by_ddns_or_cert() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.dns_provider_profile_store();
        let saved = store.insert(cf_profile("in-use")).await.unwrap().new;

        let job = DdnsJob {
            id: Uuid::new_v4(),
            name: "home-ddns".to_string(),
            enable: false,
            sources: vec![],
            zone_name: "example.com".to_string(),
            provider_profile_id: saved.id,
            ttl: None,
            max_ips_per_record: 1,
            records: vec![DdnsRecordConfig { name: "@".to_string(), enable: true }],
            update_at: 0.0,
        };
        provider.ddns_job_store().upsert_unchecked(job.clone()).await.unwrap();

        assert!(matches!(
            store.delete_and_get(saved.id).await,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::InUseByDdns(_)
            )))
        ));
        provider.ddns_job_store().delete_and_get(job.id).await.unwrap();

        let cert = CertConfig {
            id: Uuid::new_v4(),
            name: "wildcard-cert".to_string(),
            domains: vec!["*.example.com".to_string()],
            status: Default::default(),
            private_key: None,
            certificate: None,
            certificate_chain: None,
            expires_at: None,
            issued_at: None,
            status_message: None,
            cert_type: CertType::Acme(AcmeCertConfig {
                account_id: Uuid::new_v4(),
                challenge_type: ChallengeType::Dns { provider_profile_id: saved.id },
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

        assert!(matches!(
            store.delete_and_get(saved.id).await,
            Err(DbError::Validation(ServiceConfigError::DnsProviderProfile(
                DnsProviderProfileConfigError::InUseByCerts(_)
            )))
        ));

        provider.cert_store().delete_and_get(cert.id).await.unwrap();
        assert!(store.delete_and_get(saved.id).await.unwrap().is_some());
    }
}
