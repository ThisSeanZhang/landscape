//! Temporary L3 interface mapping for migrated and auto-initialized networks.
use super::repository::{LanNetworkRepository, require_network};
use crate::{iface::entity as iface, validator::reject};
use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::error::LanNetworkConfigError;
use sea_orm::{ActiveValue::Set, DatabaseTransaction, TransactionTrait, entity::prelude::*};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "lan_network_legacy_names")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub lan_network_id: Uuid,
    pub iface_name: String,
}
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}
impl ActiveModelBehavior for ActiveModel {}

async fn insert(txn: &DatabaseTransaction, id: Uuid, name: String) -> Result<(), DbError> {
    require_network(txn, id).await?;
    let iface = iface::Entity::find_by_id(&name).one(txn).await.map_err(DbError::database)?;
    if !iface.is_some_and(|i| i.zone_type == "lan" && i.controller_name.is_none()) {
        return Err(reject(LanNetworkConfigError::InvalidMember { iface_name: name }));
    }
    ActiveModel { lan_network_id: Set(id), iface_name: Set(name) }
        .insert(txn)
        .await
        .map_err(DbError::database)?;
    Ok(())
}

pub(crate) async fn replace(
    txn: &DatabaseTransaction,
    names: BTreeMap<Uuid, String>,
) -> Result<(), DbError> {
    Entity::delete_many().exec(txn).await.map_err(DbError::database)?;
    txn.execute_unprepared("DELETE FROM lan_legacy_device_names")
        .await
        .map_err(DbError::database)?;
    for (id, name) in names {
        insert(txn, id, name).await?;
    }
    Ok(())
}

impl LanNetworkRepository {
    pub async fn attach_legacy_interface(&self, id: Uuid, name: String) -> Result<(), DbError> {
        let txn = self.db.begin().await.map_err(DbError::database)?;
        insert(&txn, id, name).await?;
        txn.commit().await.map_err(DbError::database)
    }

    pub async fn legacy_interfaces(&self) -> Result<BTreeMap<Uuid, String>, DbError> {
        Ok(Entity::find()
            .all(&self.db)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(|m| (m.lan_network_id, m.iface_name))
            .collect())
    }
}
