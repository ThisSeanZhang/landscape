use std::collections::BTreeSet;

use landscape_common::database::error::DbError;
use landscape_common::domain::wan::link::{
    PortalProfile, WanLinkConfigError, WanLinkPortalConfig, WanSessionConfig,
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
};

use super::entity::{ActiveModel, Column, Entity, Model};
use crate::repository::{TryFromModel, decode_json};
use crate::validator::{RepoValidator, reject};
use crate::wan_link::entity as wan;
use crate::writer::txn_retry_loop;
use crate::{DBId, DBJson};

#[derive(Clone)]
pub struct PortalProfileRepository {
    db: DatabaseConnection,
}

impl PortalProfileRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// A WAN save may have committed while its old worker is still running.
    /// Only pair this worker's credentials with a workflow from the same snapshot.
    pub async fn find_for_wan(
        &self,
        wan_id: DBId,
        binding: &WanLinkPortalConfig,
    ) -> Result<Option<PortalProfile>, DbError> {
        let Some(id) = binding.profile_id else { return Ok(None) };
        let txn = crate::provider::begin_read_snapshot(&self.db).await?;
        let link = wan::Entity::find_by_id(wan_id)
            .select_only()
            .columns([wan::Column::Session, wan::Column::Portal])
            .into_tuple::<(DBJson, DBJson)>()
            .one(&txn)
            .await
            .map_err(DbError::database)?;
        let profile = Entity::find_by_id(id).one(&txn).await.map_err(DbError::database)?;
        txn.commit().await.map_err(DbError::database)?;

        let Some((session, portal)) = link else { return Err(DbError::Conflict) };
        let session: WanSessionConfig = decode_json(session, "session")?;
        let current: WanLinkPortalConfig = decode_json(portal, "portal")?;
        if !session.ipv4_active() || !current.enable || !current.same_runtime_as(binding) {
            return Err(DbError::Conflict);
        }
        profile.map(PortalProfile::try_from_model).transpose()
    }

    /// Roll back an inline creation only if nobody edited or bound it since.
    pub async fn delete_if_version(
        &self,
        id: DBId,
        expected: f64,
    ) -> Result<PortalProfile, DbError> {
        txn_retry_loop!(self, |txn| async move {
            let model = Entity::find_by_id(id)
                .one(txn)
                .await?
                .ok_or_else(|| reject(WanLinkConfigError::PortalProfileNotFound { id }))?;
            if model.update_at != expected {
                return Err(reject(WanLinkConfigError::PortalProfileVersionConflict).into());
            }
            let old = PortalProfile::try_from_model(model)?;
            self.before_delete(txn, &old).await?;
            let result =
                Entity::delete_by_id(id).filter(Column::UpdateAt.eq(expected)).exec(txn).await?;
            if result.rows_affected == 0 {
                return Err(reject(WanLinkConfigError::PortalProfileVersionConflict).into());
            }
            Ok(old)
        })
    }
}

crate::impl_repository!(PortalProfileRepository, Model, Entity, ActiveModel, PortalProfile, DBId);

pub(crate) async fn validate_binding(
    txn: &DatabaseTransaction,
    binding: &WanLinkPortalConfig,
) -> Result<(), DbError> {
    let Some(id) = binding.profile_id else {
        return Ok(());
    };
    let model = Entity::find_by_id(id)
        .one(txn)
        .await
        .map_err(DbError::database)?
        .ok_or_else(|| reject(WanLinkConfigError::PortalProfileNotFound { id }))?;
    if binding.expected_profile_update_at.is_some_and(|version| version != model.update_at) {
        return Err(reject(WanLinkConfigError::PortalProfileVersionConflict));
    }
    PortalProfile::try_from_model(model)?.validate_binding(binding).map_err(reject)
}

// Disabled links retain their selection, so they also protect the profile from deletion.
async fn bindings(
    txn: &DatabaseTransaction,
    id: DBId,
) -> Result<Vec<(DBId, String, WanLinkPortalConfig)>, DbError> {
    let rows = wan::Entity::find()
        .select_only()
        .columns([
            wan::Column::Id,
            wan::Column::Name,
            wan::Column::AttachIfaceName,
            wan::Column::Portal,
        ])
        .into_tuple::<(DBId, String, String, DBJson)>()
        .all(txn)
        .await
        .map_err(DbError::database)?;
    let mut result = Vec::new();
    for (link_id, name, iface, value) in rows {
        let binding: WanLinkPortalConfig = decode_json(value, "portal")?;
        if binding.profile_id == Some(id) {
            result.push((link_id, if name.is_empty() { iface } else { name }, binding));
        }
    }
    Ok(result)
}

#[async_trait::async_trait]
impl RepoValidator<PortalProfile> for PortalProfileRepository {
    fn missing(&self, config: &PortalProfile) -> DbError {
        reject(WanLinkConfigError::PortalProfileNotFound { id: config.id })
    }

    async fn check_zone(&self, _: &DatabaseTransaction, _: &PortalProfile) -> Result<(), DbError> {
        Ok(())
    }

    async fn normalize(
        &self,
        _: &DatabaseTransaction,
        config: &mut PortalProfile,
    ) -> Result<(), DbError> {
        config.name = config.name.trim().to_owned();
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &PortalProfile,
    ) -> Result<(), DbError> {
        if Entity::find()
            .filter(Column::Name.eq(&config.name))
            .filter(Column::Id.ne(config.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some()
        {
            return Err(reject(WanLinkConfigError::PortalProfileConflict {
                name: config.name.clone(),
            }));
        }
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut PortalProfile,
    ) -> Result<(), DbError> {
        let linked = bindings(txn, config.id).await?;
        if let Some(expected) = config.expected_linked_wan_ids.take() {
            let actual: BTreeSet<_> = linked.iter().map(|(id, _, _)| *id).collect();
            // Metadata-only edits never reload workers and need no reconfirmation.
            if actual != expected.into_iter().collect::<BTreeSet<_>>()
                && let Some(old) =
                    Entity::find_by_id(config.id).one(txn).await.map_err(DbError::database)?
                && PortalProfile::try_from_model(old)?.config != config.config
            {
                return Err(reject(WanLinkConfigError::PortalProfileBindingsChanged));
            }
        }
        for (_, _, binding) in linked {
            config.validate_binding(&binding).map_err(reject)?;
        }
        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &PortalProfile,
    ) -> Result<(), DbError> {
        let links: Vec<_> =
            bindings(txn, old.id).await?.into_iter().map(|(_, name, _)| name).collect();
        if !links.is_empty() {
            return Err(reject(WanLinkConfigError::PortalProfileInUse { links: links.join(", ") }));
        }
        Ok(())
    }
}
