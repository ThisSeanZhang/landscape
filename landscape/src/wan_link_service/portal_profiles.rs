use landscape_common::database::{
    ServiceConfigError, controller::ConfigStoreController, error::DbError, store::Change,
};
use landscape_common::domain::wan::link::{PortalProfile, WanLinkConfigError};
use landscape_database::portal_profile::repository::PortalProfileRepository;
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Clone)]
pub struct PortalProfileService {
    store: PortalProfileRepository,
    changes: broadcast::Sender<Uuid>,
}

impl PortalProfileService {
    pub(super) fn new(store: PortalProfileRepository) -> Self {
        Self { store, changes: broadcast::channel(64).0 }
    }

    pub async fn delete_profile(
        &self,
        id: Uuid,
        expected_update_at: Option<f64>,
    ) -> Result<(), DbError> {
        if let Some(version) = expected_update_at {
            let deleted = self.store.delete_if_version(id, version).await?;
            self.notify_deleted(deleted).await;
        } else {
            self.delete_or_err(id).await?;
        }
        Ok(())
    }

    pub(super) fn subscribe(&self) -> broadcast::Receiver<Uuid> {
        self.changes.subscribe()
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for PortalProfileService {
    type Id = Uuid;
    type Config = PortalProfile;
    type Store = PortalProfileRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Uuid) -> ServiceConfigError {
        WanLinkConfigError::PortalProfileNotFound { id }.into()
    }

    async fn notify_changed(&self, changes: Vec<Change<PortalProfile>>) {
        for Change { old, new } in changes {
            // Renaming a template must not log out an active session.
            if old.is_some_and(|p| p.config == new.config) {
                continue;
            }
            let _ = self.changes.send(new.id);
        }
    }
}
