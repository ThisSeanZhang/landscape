use std::collections::{HashMap, HashSet};

use landscape_common::database::{error::DbError, validator::ValidatableConfig};
use landscape_common::domain::iface::{CreateDevType, IfaceConfigError, NetworkIfaceConfig};
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError as Error, svi_name,
    validate_iface_modes,
};
use landscape_common::domain::wan::link::WanLinkVlanConfig;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
};

use super::{LanTopology, entity as network, member};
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
    pub(super) db: DatabaseConnection,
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
    txn: &impl sea_orm::ConnectionTrait,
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
        super::topology::clear_dependencies(txn, old).await.map(|_| ())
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

pub(super) async fn check_member(
    txn: &DatabaseTransaction,
    config: &LanNetworkMemberConfig,
) -> Result<(), DbError> {
    require_network(txn, config.lan_network_id).await?;
    let row = iface::Entity::find_by_id(&config.iface_name)
        .one(txn)
        .await
        .map_err(DbError::database)?
        .ok_or_else(|| reject(IfaceConfigError::NotFound(config.iface_name.clone())))?;
    let iface = NetworkIfaceConfig::try_from_model(row)?;
    config.validate_iface(&iface).map_err(reject)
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
        // Updating a membership replaces its old mode, including at capacity.
        let others = member::Entity::find()
            .select_only()
            .column(member::Column::Tagged)
            .filter(member::Column::IfaceName.eq(&config.iface_name))
            .filter(member::Column::LanNetworkId.ne(config.lan_network_id))
            .into_tuple::<bool>()
            .all(txn)
            .await
            .map_err(DbError::database)?;
        validate_iface_modes(&config.iface_name, others.into_iter().chain([config.tagged]))
            .map_err(reject)
    }
}

/// Snapshot imports insert rows directly. Check the final topology before commit.
pub(crate) async fn validate_import(txn: &DatabaseTransaction) -> Result<(), DbError> {
    let topology = super::topology::read_topology(txn).await?;
    validate_topology(txn, &topology).await?;
    let ids: HashSet<_> = topology.networks.iter().map(|n| n.id).collect();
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
    Ok(())
}

/// Validate against the final set, including new UUIDs and simultaneous VID/PVID swaps.
pub(super) async fn validate_topology(
    txn: &DatabaseTransaction,
    topology: &LanTopology,
) -> Result<(), DbError> {
    let mut ids = HashSet::new();
    let mut vids = HashMap::new();
    if !topology.networks.is_empty() {
        let wire = wire_vids(txn).await?;
        for network in &topology.networks {
            network.validate()?;
            if !ids.insert(network.id) {
                return Err(reject(Error::DuplicateId { id: network.id }));
            }
            if let Some(owner) = vids.insert(network.vid, &network.name) {
                return Err(reject(Error::VidInUse { vid: network.vid, owner: owner.clone() }));
            }
            check_wire_vid(&wire, network.vid)?;
        }
    }
    if topology.members.is_empty() {
        return Ok(());
    }
    // Fetch each port once, even on a full trunk.
    let names: HashSet<_> = topology.members.iter().map(|m| m.iface_name.as_str()).collect();
    let mut ports = HashMap::new();
    for row in iface::Entity::find()
        .filter(iface::Column::Name.is_in(names))
        .all(txn)
        .await
        .map_err(DbError::database)?
    {
        let port = NetworkIfaceConfig::try_from_model(row)?;
        ports.insert(port.name.clone(), port);
    }
    let mut keys = HashSet::new();
    let mut modes_by_port = HashMap::<&str, Vec<bool>>::new();
    for config in &topology.members {
        config.validate()?;
        let id = config.lan_network_id;
        if !ids.contains(&id) {
            return Err(reject(Error::UnknownNetwork { id }));
        }
        if !keys.insert((id, &config.iface_name)) {
            return Err(reject(Error::DuplicateMember {
                id,
                iface_name: config.iface_name.clone(),
            }));
        }
        let port = ports
            .get(&config.iface_name)
            .ok_or_else(|| reject(IfaceConfigError::NotFound(config.iface_name.clone())))?;
        config.validate_iface(port).map_err(reject)?;
        modes_by_port.entry(&config.iface_name).or_default().push(config.tagged);
    }
    for (name, modes) in modes_by_port {
        validate_iface_modes(name, modes).map_err(reject)?;
    }
    Ok(())
}

/// Interface names are resolved at runtime and are never service configuration keys.
#[derive(Debug, Clone)]
pub struct LanInterface {
    pub id: DBId,
    pub name: String,
    pub vid: u16,
    pub iface_name: String,
}

impl From<network::Model> for LanInterface {
    fn from(row: network::Model) -> Self {
        Self {
            id: row.id,
            name: row.name,
            vid: row.vid,
            iface_name: svi_name(row.vid),
        }
    }
}

impl LanNetworkRepository {
    /// Preflight before removing a kernel device. The write transaction repeats this check.
    pub async fn ensure_iface_deletable(&self, name: &str) -> Result<(), DbError> {
        check_iface_delete(&self.db, name).await
    }

    pub async fn interfaces(&self) -> Result<Vec<LanInterface>, DbError> {
        use sea_orm::QueryOrder;
        Ok(network::Entity::find()
            .order_by_asc(network::Column::Vid)
            .all(&self.db)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(LanInterface::from)
            .collect())
    }

    pub async fn iface_for_network(&self, id: DBId) -> Result<String, DbError> {
        Ok(self.resolve_interface(id).await?.iface_name)
    }

    /// Resolve the SVI name and its internal VID from the same network record.
    pub async fn resolve_interface(&self, id: DBId) -> Result<LanInterface, DbError> {
        network::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(DbError::database)?
            .map(LanInterface::from)
            .ok_or_else(|| reject(Error::UnknownNetwork { id }))
    }
}
