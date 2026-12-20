//! Persist explicit removals for traditional bridges across restarts. The
//! dedicated VLAN switch reconciles all its ports directly from the plan.
use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, LanNetworkMode,
};
use sea_orm::{ActiveValue::Set, DatabaseTransaction, entity::prelude::*, sea_query::OnConflict};

use super::{entity as network, member, repository::LanNetworkRepository};
use crate::repository::TryFromModel;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "lan_pending_detaches")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub bridge: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub port: String,
    pub lan_network_id: Uuid,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

fn master(mode: &LanNetworkMode) -> Option<&str> {
    match mode {
        LanNetworkMode::Interface { iface_name, create_bridge: true } => Some(iface_name),
        LanNetworkMode::Interface { .. } | LanNetworkMode::VlanFiltering { .. } => None,
    }
}

async fn queue(
    txn: &DatabaseTransaction,
    network_id: Uuid,
    bridge: &str,
    port: String,
) -> Result<(), DbError> {
    Entity::insert(ActiveModel {
        bridge: Set(bridge.to_owned()),
        port: Set(port),
        lan_network_id: Set(network_id),
    })
    .on_conflict(
        OnConflict::columns([Column::Bridge, Column::Port])
            .update_column(Column::LanNetworkId)
            .to_owned(),
    )
    .exec(txn)
    .await
    .map_err(DbError::database)?;
    Ok(())
}

pub(super) async fn remove_member(
    txn: &DatabaseTransaction,
    old: &LanNetworkMemberConfig,
) -> Result<(), DbError> {
    if let Some(row) =
        network::Entity::find_by_id(old.lan_network_id).one(txn).await.map_err(DbError::database)?
        && let Some(bridge) = master(&LanNetworkConfig::try_from_model(row)?.mode)
    {
        queue(txn, old.lan_network_id, bridge, old.iface_name.clone()).await?;
    }
    Ok(())
}

pub(super) async fn retire(
    txn: &DatabaseTransaction,
    old: &LanNetworkConfig,
    next: Option<&LanNetworkMode>,
) -> Result<(), DbError> {
    let Some(bridge) = master(&old.mode) else { return Ok(()) };
    if next.and_then(master) == Some(bridge) {
        return Ok(());
    }
    for port in member::Entity::find()
        .filter(member::Column::LanNetworkId.eq(old.id))
        .all(txn)
        .await
        .map_err(DbError::database)?
    {
        queue(txn, old.id, bridge, port.iface_name).await?;
    }
    Ok(())
}

pub(crate) async fn before_import(txn: &DatabaseTransaction) -> Result<(), DbError> {
    for row in network::Entity::find().all(txn).await.map_err(DbError::database)? {
        retire(txn, &LanNetworkConfig::try_from_model(row)?, None).await?;
    }
    Ok(())
}

impl LanNetworkRepository {
    pub async fn pending_detaches(&self) -> Result<Vec<(String, String, Uuid)>, DbError> {
        Ok(Entity::find()
            .all(&self.db)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(|m| (m.bridge, m.port, m.lan_network_id))
            .collect())
    }

    pub async fn finish_detach(&self, bridge: String, port: String) -> Result<(), DbError> {
        Entity::delete_by_id((bridge, port)).exec(&self.db).await.map_err(DbError::database)?;
        Ok(())
    }
}
