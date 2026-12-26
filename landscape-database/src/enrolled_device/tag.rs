use std::collections::{HashMap, HashSet};

use landscape_common::{
    database::{error::DbError, validator::ValidatableConfig},
    domain::{
        device::{DeviceTag, EnrolledDevice, EnrolledDeviceConfigError as TagError},
        init::InitConfig,
    },
};
use sea_orm::{ActiveValue::Set, DatabaseTransaction, QueryOrder, QuerySelect, entity::prelude::*};

use super::entity as device;
use crate::provider::SnapshotError;
use crate::repository::{TryFromModel, UpdateActiveModel, decode_json};
use crate::validator::{RepoValidator, reject};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "device_tags")]
#[cfg_attr(feature = "postgres", sea_orm(schema_name = "public"))]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    #[sea_orm(unique)]
    pub name_key: String,
    pub color: String,
    pub update_at: f64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for DeviceTag {
    fn try_from_model(row: Model) -> Result<Self, DbError> {
        Ok(Self {
            id: row.id,
            name: row.name,
            color: row.color,
            update_at: row.update_at,
        })
    }
}

impl From<DeviceTag> for ActiveModel {
    fn from(tag: DeviceTag) -> Self {
        let mut active = Self { id: Set(tag.id), ..Default::default() };
        tag.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for DeviceTag {
    fn update(self, active: &mut ActiveModel) {
        active.name_key = Set(self.name_key());
        active.name = Set(self.name.trim().to_owned());
        active.color = Set(self.color);
        active.update_at = Set(self.update_at);
    }
}

#[derive(Clone)]
pub struct DeviceTagRepository {
    db: DatabaseConnection,
}

impl DeviceTagRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(DeviceTagRepository, Model, Entity, ActiveModel, DeviceTag, Uuid);

#[async_trait::async_trait]
impl RepoValidator<DeviceTag> for DeviceTagRepository {
    fn missing(&self, tag: &DeviceTag) -> DbError {
        reject(TagError::TagNotFound(tag.id))
    }

    async fn check_zone(&self, _: &DatabaseTransaction, _: &DeviceTag) -> Result<(), DbError> {
        Ok(())
    }

    async fn normalize(
        &self,
        _links: &crate::wan_link::repository::WanLinkNames<'_>,
        tag: &mut DeviceTag,
    ) -> Result<(), DbError> {
        tag.name = tag.name.trim().to_owned();
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        tag: &DeviceTag,
    ) -> Result<(), DbError> {
        if Entity::find()
            .filter(Column::NameKey.eq(tag.name_key()))
            .filter(Column::Id.ne(tag.id))
            .one(txn)
            .await
            .map_err(DbError::database)?
            .is_some()
        {
            return Err(reject(TagError::TagNameConflict { name: tag.name.clone() }));
        }
        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        tag: &DeviceTag,
    ) -> Result<(), DbError> {
        // Serialize against device saves referencing this tag before scanning the JSON lists.
        Entity::find_by_id(tag.id).lock_exclusive().one(txn).await.map_err(DbError::database)?;
        let rows = device::Entity::find()
            .order_by_asc(device::Column::Id)
            .lock_exclusive()
            .all(txn)
            .await
            .map_err(DbError::database)?;
        for row in rows {
            let mut ids: Vec<Uuid> = decode_json(row.tag, "tag")?;
            if !ids.contains(&tag.id) {
                continue;
            }
            ids.retain(|id| *id != tag.id);
            let version =
                landscape_common::utils::time::get_f64_timestamp().max(row.update_at + 1.0);
            device::ActiveModel {
                id: Set(row.id),
                tag: Set(serde_json::json!(ids)),
                update_at: Set(version),
                ..Default::default()
            }
            .update(txn)
            .await
            .map_err(DbError::database)?;
        }
        Ok(())
    }
}

const COLORS: [&str; 8] =
    ["#2080f0", "#18a058", "#d97706", "#8b5cf6", "#0891b2", "#e05279", "#6366f1", "#64748b"];

#[derive(Default)]
struct TagIndex {
    names: HashMap<String, Uuid>,
    ids: HashSet<Uuid>,
}

impl TagIndex {
    fn add(&mut self, tag: &DeviceTag) -> Result<(), DbError> {
        tag.validate()?;
        if self.names.insert(tag.name_key(), tag.id).is_some() {
            return Err(reject(TagError::TagNameConflict { name: tag.name.clone() }));
        }
        if !self.ids.insert(tag.id) {
            return Err(DbError::Conflict);
        }
        Ok(())
    }

    fn resolve(&mut self, config: &mut EnrolledDevice) -> Result<Vec<DeviceTag>, DbError> {
        let mut added = Vec::new();
        let mut seen = HashSet::new();
        config.tag_ids.retain(|id| seen.insert(*id));
        for id in &config.tag_ids {
            if !self.ids.contains(id) {
                return Err(reject(TagError::TagNotFound(*id)));
            }
        }
        for raw in std::mem::take(&mut config.legacy_tags) {
            let name = raw.trim();
            if name.is_empty() {
                continue;
            }
            let id = if let Some(id) = self.names.get(&name.to_lowercase()) {
                *id
            } else {
                let tag = DeviceTag::new(name.into(), COLORS[self.ids.len() % COLORS.len()].into());
                self.add(&tag)?;
                let id = tag.id;
                added.push(tag);
                id
            };
            if seen.insert(id) {
                config.tag_ids.push(id);
            }
        }
        Ok(added)
    }
}

pub(super) async fn validate_tag_ids(
    txn: &DatabaseTransaction,
    ids: &mut Vec<Uuid>,
) -> Result<(), DbError> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    // Hold the referenced tags through the device write, in a stable lock order.
    let existing = Entity::find()
        .select_only()
        .column(Column::Id)
        .filter(Column::Id.is_in(ids.iter().copied()))
        .order_by_asc(Column::Id)
        .lock_shared()
        .into_tuple::<Uuid>()
        .all(txn)
        .await
        .map_err(DbError::database)?;
    for id in existing {
        seen.remove(&id);
    }
    if let Some(id) = ids.iter().find(|id| seen.contains(id)) {
        return Err(reject(TagError::TagNotFound(*id)));
    }
    Ok(())
}

pub(crate) fn prepare_import(cfg: &mut InitConfig) -> Result<(), SnapshotError> {
    let mut index = TagIndex::default();
    for (i, tag) in cfg.device_tags.iter().enumerate() {
        index.add(tag).map_err(|e| SnapshotError::item("device_tags", i, e))?;
    }
    for (i, device) in cfg.enrolled_devices.iter_mut().enumerate() {
        device
            .icon
            .validate()
            .map_err(|e| SnapshotError::at(format!("enrolled_devices[{i}].icon"), reject(e)))?;
        cfg.device_tags.extend(
            index.resolve(device).map_err(|e| SnapshotError::item("enrolled_devices", i, e))?,
        );
    }
    Ok(())
}
