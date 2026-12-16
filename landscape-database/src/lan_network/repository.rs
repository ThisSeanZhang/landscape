use std::collections::HashMap;

use landscape_common::database::{error::DbError, validator::ValidatableConfig};
use landscape_common::domain::iface::{CreateDevType, IfaceConfigError, NetworkIfaceConfig};
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError as Error,
};
use landscape_common::domain::wan::link::WanLinkVlanConfig;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect,
    sea_query::{Alias, Expr, Query},
};

use super::{entity as network, member};
use crate::DBId;
use crate::iface::entity as iface;
use crate::repository::{TryFromModel, decode_json};
use crate::validator::{RepoValidator, reject};
use crate::wan_link::entity as wan;

#[derive(Clone)]
pub struct LanNetworkRepository {
    db: DatabaseConnection,
}

impl LanNetworkRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[derive(Clone)]
pub struct LanNetworkMemberRepository {
    db: DatabaseConnection,
}

impl LanNetworkMemberRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    LanNetworkRepository,
    network::Model,
    network::Entity,
    network::ActiveModel,
    LanNetworkConfig,
    DBId
);
crate::impl_repository!(
    LanNetworkMemberRepository,
    member::Model,
    member::Entity,
    member::ActiveModel,
    LanNetworkMemberConfig,
    (DBId, String)
);

pub(crate) fn wan_vids(vlan: &WanLinkVlanConfig) -> impl Iterator<Item = u16> {
    match *vlan {
        WanLinkVlanConfig::None => [None, None],
        WanLinkVlanConfig::Single { vid, .. } => [Some(vid), None],
        WanLinkVlanConfig::QinQ { s_vid, c_vid, .. } => [Some(s_vid), Some(c_vid)],
    }
    .into_iter()
    .flatten()
}

/// Wire tags may repeat on isolated ports. No switch VID may use any of them.
async fn wire_vids(txn: &DatabaseTransaction) -> Result<HashMap<u16, String>, DbError> {
    let mut tags = HashMap::new();
    let devices = iface::Entity::find()
        .select_only()
        .columns([iface::Column::Name, iface::Column::CreateDevType])
        .into_tuple::<(String, crate::DBJson)>()
        .all(txn)
        .await
        .map_err(DbError::database)?;
    for (name, kind) in devices {
        if let CreateDevType::Vlan { vlan_id, .. } = decode_json(kind, "create_dev_type")? {
            tags.insert(vlan_id, name);
        }
    }
    let links = wan::Entity::find()
        .select_only()
        .columns([wan::Column::AttachIfaceName, wan::Column::Vlan])
        .into_tuple::<(String, crate::DBJson)>()
        .all(txn)
        .await
        .map_err(DbError::database)?;
    for (name, vlan) in links {
        for vid in wan_vids(&decode_json(vlan, "vlan")?) {
            tags.insert(vid, name.clone());
        }
    }
    Ok(tags)
}

pub(crate) async fn check_lan_vid(
    txn: &DatabaseTransaction,
    vid: u16,
    except: Option<DBId>,
) -> Result<(), DbError> {
    if let Some(other) = network::Entity::find()
        .filter(network::Column::Vid.eq(vid))
        .one(txn)
        .await
        .map_err(DbError::database)?
        && Some(other.id) != except
    {
        return Err(reject(Error::VidInUse { vid, owner: other.name }));
    }
    Ok(())
}

pub(crate) async fn check_iface_memberships(
    txn: &DatabaseTransaction,
    config: &NetworkIfaceConfig,
) -> Result<(), DbError> {
    for row in member::Entity::find()
        .filter(member::Column::IfaceName.eq(&config.name))
        .all(txn)
        .await
        .map_err(DbError::database)?
    {
        LanNetworkMemberConfig::try_from_model(row)?.validate_iface(config).map_err(reject)?;
    }
    Ok(())
}

pub(crate) async fn check_iface_delete(
    txn: &DatabaseTransaction,
    name: &str,
) -> Result<(), DbError> {
    if member::Entity::find()
        .filter(member::Column::IfaceName.eq(name))
        .one(txn)
        .await
        .map_err(DbError::database)?
        .is_some()
    {
        return Err(reject(Error::IfaceInUse { iface_name: name.to_owned() }));
    }
    Ok(())
}

#[async_trait::async_trait]
impl RepoValidator<LanNetworkConfig> for LanNetworkRepository {
    async fn check_zone(
        &self,
        _: &DatabaseTransaction,
        _: &LanNetworkConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut LanNetworkConfig,
    ) -> Result<(), DbError> {
        check_lan_vid(txn, config.vid, Some(config.id)).await?;
        check_wire_vid(&wire_vids(txn).await?, config.vid)
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &LanNetworkConfig,
    ) -> Result<(), DbError> {
        // The legacy service entities still expose iface_name during the transition.
        for table in [
            "lan_network_members",
            "dhcp_v4_server_configs",
            "lan_ipv6_service_configs_v2",
            "route_lan_service_configs",
            "enrolled_devices",
        ] {
            let query = Query::select()
                .expr(Expr::val(1))
                .from(Alias::new(table))
                .and_where(Expr::col(Alias::new("lan_network_id")).eq(old.id))
                .limit(1)
                .to_owned();
            if txn
                .query_one(txn.get_database_backend().build(&query))
                .await
                .map_err(DbError::database)?
                .is_some()
            {
                return Err(reject(Error::NetworkInUse { id: old.id }));
            }
        }
        Ok(())
    }
}

fn check_wire_vid(wire: &HashMap<u16, String>, vid: u16) -> Result<(), DbError> {
    if let Some(owner) = wire.get(&vid) {
        return Err(reject(Error::VidInUse { vid, owner: owner.clone() }));
    }
    Ok(())
}

async fn check_member(
    txn: &DatabaseTransaction,
    config: &LanNetworkMemberConfig,
) -> Result<(), DbError> {
    let id = config.lan_network_id;
    if network::Entity::find_by_id(id).one(txn).await.map_err(DbError::database)?.is_none() {
        return Err(reject(Error::UnknownNetwork { id }));
    }
    let row = iface::Entity::find_by_id(&config.iface_name)
        .one(txn)
        .await
        .map_err(DbError::database)?
        .ok_or_else(|| reject(IfaceConfigError::NotFound(config.iface_name.clone())))?;
    config.validate_iface(&NetworkIfaceConfig::try_from_model(row)?).map_err(reject)
}

#[async_trait::async_trait]
impl RepoValidator<LanNetworkMemberConfig> for LanNetworkMemberRepository {
    async fn check_zone(
        &self,
        txn: &DatabaseTransaction,
        config: &LanNetworkMemberConfig,
    ) -> Result<(), DbError> {
        check_member(txn, config).await
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut LanNetworkMemberConfig,
    ) -> Result<(), DbError> {
        if !config.tagged
            && member::Entity::find()
                .filter(member::Column::IfaceName.eq(&config.iface_name))
                .filter(member::Column::LanNetworkId.ne(config.lan_network_id))
                .filter(member::Column::Tagged.eq(false))
                .one(txn)
                .await
                .map_err(DbError::database)?
                .is_some()
        {
            return Err(reject(Error::DuplicateUntagged { iface_name: config.iface_name.clone() }));
        }
        Ok(())
    }
}

/// Snapshot imports insert rows directly. Check the final topology before commit.
pub(crate) async fn validate_import(txn: &DatabaseTransaction) -> Result<(), DbError> {
    let networks = network::Entity::find().all(txn).await.map_err(DbError::database)?;
    if !networks.is_empty() {
        let wire = wire_vids(txn).await?;
        for row in networks {
            check_wire_vid(&wire, row.vid)?;
            LanNetworkConfig::try_from_model(row)?.validate()?;
        }
    }
    for row in member::Entity::find().all(txn).await.map_err(DbError::database)? {
        let config = LanNetworkMemberConfig::try_from_model(row)?;
        config.validate()?;
        check_member(txn, &config).await?;
    }
    Ok(())
}
