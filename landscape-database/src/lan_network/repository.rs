use std::collections::HashMap;

use landscape_common::database::{error::DbError, validator::ValidatableConfig};
use landscape_common::domain::iface::{CreateDevType, IfaceConfigError, NetworkIfaceConfig};
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError as Error,
};
use landscape_common::domain::wan::link::WanLinkVlanConfig;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
};

use super::{entity as network, member};
use crate::DBId;
use crate::iface::entity as iface;
use crate::repository::{TryFromModel, decode_json};
use crate::validator::{RepoValidator, reject};
use crate::wan_link::entity as wan;
use crate::{
    dhcp_v4_server::entity as dhcp, enrolled_device::entity as device, lan_ipv6_v2::entity as ipv6,
    route_lan::entity as route,
};

#[derive(Clone)]
pub struct LanNetworkRepository {
    pub(super) db: DatabaseConnection,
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
    if config.zone_type != landscape_common::domain::iface::IfaceZoneType::Lan
        || config.controller_name.is_some()
    {
        check_legacy_iface(txn, &config.name).await?;
    }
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

async fn check_legacy_iface(db: &impl sea_orm::ConnectionTrait, name: &str) -> Result<(), DbError> {
    use super::legacy;
    if legacy::Entity::find()
        .filter(legacy::Column::IfaceName.eq(name))
        .one(db)
        .await
        .map_err(DbError::database)?
        .is_some()
    {
        return Err(reject(Error::IfaceInUse { iface_name: name.to_owned() }));
    }
    Ok(())
}

pub(crate) async fn check_iface_delete(
    txn: &impl sea_orm::ConnectionTrait,
    name: &str,
) -> Result<(), DbError> {
    check_legacy_iface(txn, name).await?;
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
        // Keep device identities and static assignments for the operator to
        // reassign. Bump versions so stale editors cannot restore deleted IDs.
        use sea_orm::{ActiveModelTrait, ActiveValue::Set, IntoActiveModel};
        let now = landscape_common::utils::time::get_f64_timestamp();
        for row in device::Entity::find()
            .filter(device::Column::LanNetworkId.eq(old.id))
            .all(txn)
            .await
            .map_err(DbError::database)?
        {
            let timestamp = now.max(row.update_at + 1.0);
            let mut device = row.into_active_model();
            device.lan_network_id = Set(None);
            device.update_at = Set(timestamp);
            device.update(txn).await.map_err(DbError::database)?;
        }
        super::legacy::Entity::delete_by_id(old.id).exec(txn).await.map_err(DbError::database)?;
        dhcp::Entity::delete_by_id(old.id).exec(txn).await.map_err(DbError::database)?;
        ipv6::Entity::delete_by_id(old.id).exec(txn).await.map_err(DbError::database)?;
        route::Entity::delete_by_id(old.id).exec(txn).await.map_err(DbError::database)?;
        member::Entity::delete_many()
            .filter(member::Column::LanNetworkId.eq(old.id))
            .exec(txn)
            .await
            .map_err(DbError::database)?;
        Ok(())
    }
}

fn check_wire_vid(wire: &HashMap<u16, String>, vid: u16) -> Result<(), DbError> {
    if let Some(owner) = wire.get(&vid) {
        return Err(reject(Error::VidInUse { vid, owner: owner.clone() }));
    }
    Ok(())
}

pub(crate) async fn require_network(txn: &DatabaseTransaction, id: DBId) -> Result<(), DbError> {
    if id.is_nil()
        || network::Entity::find_by_id(id).one(txn).await.map_err(DbError::database)?.is_none()
    {
        return Err(reject(Error::UnknownNetwork { id }));
    }
    Ok(())
}

async fn check_member(
    txn: &DatabaseTransaction,
    config: &LanNetworkMemberConfig,
) -> Result<(), DbError> {
    require_network(txn, config.lan_network_id).await?;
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
    let ids: std::collections::HashSet<_> = networks.iter().map(|n| n.id).collect();
    let mut references = dhcp::Entity::find()
        .select_only()
        .column(dhcp::Column::LanNetworkId)
        .into_tuple::<DBId>()
        .all(txn)
        .await
        .map_err(DbError::database)?;
    references.extend(
        ipv6::Entity::find()
            .select_only()
            .column(ipv6::Column::LanNetworkId)
            .into_tuple::<DBId>()
            .all(txn)
            .await
            .map_err(DbError::database)?,
    );
    references.extend(
        route::Entity::find()
            .select_only()
            .column(route::Column::LanNetworkId)
            .into_tuple::<DBId>()
            .all(txn)
            .await
            .map_err(DbError::database)?,
    );
    references.extend(
        device::Entity::find()
            .select_only()
            .column(device::Column::LanNetworkId)
            .filter(device::Column::LanNetworkId.is_not_null())
            .distinct()
            .into_tuple::<DBId>()
            .all(txn)
            .await
            .map_err(DbError::database)?,
    );
    if let Some(id) = references.into_iter().find(|id| !ids.contains(id)) {
        return Err(reject(Error::UnknownNetwork { id }));
    }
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

/// Temporary adapter while the legacy devices still exist. Interface names
/// are resolved at runtime and are never service configuration keys.
#[derive(sea_orm::FromQueryResult, Debug, Clone)]
pub struct LanInterface {
    pub id: DBId,
    pub name: String,
    pub vid: u16,
    pub iface_name: String,
}

impl LanNetworkRepository {
    pub async fn ensure_not_legacy_iface(&self, name: &str) -> Result<(), DbError> {
        check_legacy_iface(&self.db, name).await
    }

    /// Preflight before removing a kernel device. The write transaction repeats this check.
    pub async fn ensure_iface_deletable(&self, name: &str) -> Result<(), DbError> {
        check_iface_delete(&self.db, name).await
    }

    pub async fn interfaces(&self) -> Result<Vec<LanInterface>, DbError> {
        use sea_orm::{ConnectionTrait, DbBackend, FromQueryResult, Statement};
        let logical_name = match self.db.get_database_backend() {
            DbBackend::MySql => "CONCAT('ld_sw.', n.vid)",
            _ => "'ld_sw.' || n.vid",
        };
        LanInterface::find_by_statement(Statement::from_string(self.db.get_database_backend(),
            format!("SELECT n.id, n.name, n.vid, COALESCE(l.iface_name, {logical_name}) AS iface_name
             FROM lan_networks n LEFT JOIN lan_network_legacy_names l ON l.lan_network_id=n.id ORDER BY n.vid")
        )).all(&self.db).await.map_err(DbError::database)
    }

    pub async fn iface_for_network(&self, id: DBId) -> Result<String, DbError> {
        self.interfaces()
            .await?
            .into_iter()
            .find(|n| n.id == id)
            .map(|n| n.iface_name)
            .ok_or_else(|| reject(Error::UnknownNetwork { id }))
    }

    pub async fn network_for_iface(&self, iface_name: &str) -> Result<Option<DBId>, DbError> {
        Ok(self.interfaces().await?.into_iter().find(|n| n.iface_name == iface_name).map(|n| n.id))
    }
}
