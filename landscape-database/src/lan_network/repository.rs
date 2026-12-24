use std::collections::{HashMap, HashSet};

use landscape_common::database::{error::DbError, validator::ValidatableConfig};
use landscape_common::domain::iface::{CreateDevType, IfaceConfigError, NetworkIfaceConfig};
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, LanNetworkMode,
    error::LanNetworkConfigError as Error, svi_name, validate_iface_modes,
};
use landscape_common::domain::wan::link::{WanLinkConfigError, WanLinkKind, WanLinkVlanConfig};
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
    static_route::entity as route,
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
        let vlan: WanLinkVlanConfig = decode_json(vlan, "vlan")?;
        for vid in vlan.ingress_vids().into_iter().flatten() {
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

/// Traditional LAN bridges own their ports even when the kernel master is offline.
/// The VLAN-filtering switch handles independent tags on its ports.
pub(crate) async fn check_vlan_parent_bridge(
    db: &impl sea_orm::ConnectionTrait,
    name: &str,
) -> Result<(), DbError> {
    use sea_orm::{Condition, QueryTrait};
    let memberships = member::Entity::find()
        .select_only()
        .column(member::Column::LanNetworkId)
        .filter(member::Column::IfaceName.eq(name))
        .into_query();
    if network::Entity::find()
        .filter(network::Column::CreateBridge.eq(true))
        .filter(
            Condition::any()
                .add(network::Column::IfaceName.eq(name))
                .add(network::Column::Id.in_subquery(memberships)),
        )
        .one(db)
        .await
        .map_err(DbError::database)?
        .is_some()
    {
        return Err(reject(IfaceConfigError::VlanParentZone { name: name.into() }));
    }
    Ok(())
}

pub(crate) async fn check_iface_memberships(
    txn: &DatabaseTransaction,
    config: &NetworkIfaceConfig,
) -> Result<(), DbError> {
    if let Some(owner) = network::Entity::find()
        .filter(network::Column::IfaceName.eq(&config.name))
        .one(txn)
        .await
        .map_err(DbError::database)?
    {
        check_direct_iface(config, owner.create_bridge)?;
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

pub(crate) async fn check_iface_delete(
    txn: &impl sea_orm::ConnectionTrait,
    name: &str,
) -> Result<(), DbError> {
    check_iface_release(txn, name, false).await
}

pub(crate) async fn check_iface_release(
    txn: &impl sea_orm::ConnectionTrait,
    name: &str,
    keep_direct: bool,
) -> Result<(), DbError> {
    let mut owners = network::Entity::find().filter(network::Column::IfaceName.eq(name));
    if keep_direct {
        owners = owners.filter(network::Column::CreateBridge.eq(true));
    }
    if owners.one(txn).await.map_err(DbError::database)?.is_some()
        || member::Entity::find()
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
    fn missing(&self, config: &LanNetworkConfig) -> DbError {
        reject(Error::UnknownNetwork { id: config.id })
    }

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
        if let Some(vid) = config.vid() {
            check_lan_vid(txn, vid, Some(config.id)).await?;
            check_wire_vid(&wire_vids(txn).await?, vid)?;
        }
        check_interface(txn, config).await?;
        let mut topology = super::topology::read_topology(txn).await?;
        if let Some(old) = topology.networks.iter().find(|n| n.id == config.id) {
            super::detach::retire(txn, old, Some(&config.mode)).await?;
        }
        topology.networks.retain(|n| n.id != config.id);
        topology.networks.push(config.clone());
        validate_ownership(txn, &topology).await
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

pub(crate) async fn require_manual_network(
    txn: &DatabaseTransaction,
    id: DBId,
) -> Result<(), DbError> {
    if id.is_nil() {
        return Err(reject(Error::UnknownNetwork { id }));
    }
    let Some(row) = network::Entity::find_by_id(id).one(txn).await.map_err(DbError::database)?
    else {
        return Err(reject(Error::UnknownNetwork { id }));
    };
    if row.source == "container" {
        return Err(reject(Error::ManagedByContainer { id }));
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
    // Membership PUT uses a version as a precondition. A removal invalidates it.
    fn missing(&self, _: &LanNetworkMemberConfig) -> DbError {
        DbError::Conflict
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &LanNetworkMemberConfig,
    ) -> Result<(), DbError> {
        super::detach::remove_member(txn, old).await
    }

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
        let mut topology = super::topology::read_topology(txn).await?;
        topology.members.retain(|m| {
            m.iface_name != config.iface_name || m.lan_network_id != config.lan_network_id
        });
        topology.members.push(config.clone());
        validate_ownership(txn, &topology).await
    }
}

fn check_direct_iface(iface: &NetworkIfaceConfig, bridge: bool) -> Result<(), DbError> {
    if bridge
        || iface.controller_name.is_some()
        || iface.zone_type != landscape_common::domain::iface::IfaceZoneType::Lan
    {
        return Err(reject(Error::IfaceInUse { iface_name: iface.name.clone() }));
    }
    Ok(())
}

async fn check_interface(
    txn: &DatabaseTransaction,
    network: &LanNetworkConfig,
) -> Result<(), DbError> {
    if let LanNetworkMode::Interface { iface_name, create_bridge } = &network.mode {
        if *create_bridge
            && crate::container_network::entity::ContainerNetworkEntity::find()
                .filter(crate::container_network::entity::Column::BridgeName.eq(iface_name))
                .one(txn)
                .await
                .map_err(DbError::database)?
                .is_some()
        {
            return Err(reject(Error::IfaceInUse { iface_name: iface_name.clone() }));
        }
        if let Some(row) =
            iface::Entity::find_by_id(iface_name).one(txn).await.map_err(DbError::database)?
        {
            check_direct_iface(&NetworkIfaceConfig::try_from_model(row)?, *create_bridge)?;
        }
    }
    Ok(())
}

// Only VLAN-filtering members can share an interface. Direct bindings own the
// interface name, including when the external interface is currently offline.
pub(super) async fn validate_ownership(
    txn: &DatabaseTransaction,
    topology: &LanTopology,
) -> Result<(), DbError> {
    let mut bridge_ports = HashSet::new();
    let mut exclusive = HashSet::new();
    let mut networks = HashMap::new();
    let mut modes = HashMap::<&str, Vec<bool>>::new();
    for network in &topology.networks {
        networks.insert(network.id, &network.mode);
        if let LanNetworkMode::Interface { iface_name, create_bridge } = &network.mode {
            if !exclusive.insert(iface_name.as_str()) {
                return Err(reject(Error::IfaceInUse { iface_name: iface_name.clone() }));
            }
            if *create_bridge {
                bridge_ports.insert(iface_name.as_str());
            }
        }
    }
    for m in &topology.members {
        let name = m.iface_name.as_str();
        let id = m.lan_network_id;
        let mode = networks.get(&id).ok_or_else(|| reject(Error::UnknownNetwork { id }))?;
        if exclusive.contains(name) {
            return Err(reject(Error::IfaceInUse { iface_name: name.into() }));
        }
        if let LanNetworkMode::Interface { create_bridge, .. } = mode {
            if !create_bridge || m.tagged {
                return Err(reject(Error::InvalidMember { iface_name: name.into() }));
            }
            if modes.contains_key(name) {
                return Err(reject(Error::IfaceInUse { iface_name: name.into() }));
            }
            exclusive.insert(name);
            bridge_ports.insert(name);
        }
        modes.entry(name).or_default().push(m.tagged);
    }
    // A PPP device may have no managed iface row while disconnected.
    for session in crate::wan_link::repository::sessions(txn).await? {
        if let WanLinkKind::Pppd { ppp_iface_name, .. } = session.kind
            && (exclusive.contains(ppp_iface_name.as_str())
                || modes.contains_key(ppp_iface_name.as_str()))
        {
            return Err(reject(WanLinkConfigError::PppIfaceConflictsWithExisting {
                ppp_iface_name,
            }));
        }
    }
    if !bridge_ports.is_empty() {
        crate::iface::repository::check_no_vlan_children(txn, |name| bridge_ports.contains(name))
            .await?;
    }
    for (name, modes) in modes {
        validate_iface_modes(name, modes).map_err(reject)?;
    }
    Ok(())
}

/// Older snapshots kept some LAN ports unassigned. Only recover explicit
/// bindings that do not conflict with WAN services.
pub(crate) fn restore_legacy_lan_zones(cfg: &mut landscape_common::domain::init::InitConfig) {
    use landscape_common::domain::iface::IfaceZoneType;
    let mut ports: HashSet<_> =
        cfg.lan_network_members.iter().map(|m| m.iface_name.as_str()).collect();
    for lan in &cfg.lan_networks {
        if let LanNetworkMode::Interface { iface_name, create_bridge: false } = &lan.mode {
            ports.insert(iface_name);
        }
    }
    for iface in &mut cfg.ifaces {
        if iface.zone_type == IfaceZoneType::Undefined
            && ports.contains(iface.name.as_str())
            && !cfg.wan_links.iter().any(|l| l.attach_iface_name == iface.name)
            && !cfg.route_wans.iter().any(|r| r.iface_name == iface.name)
        {
            iface.zone_type = IfaceZoneType::Lan;
        }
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
            .filter(route::Column::LanNetworkId.is_not_null())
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

/// Check all imported network, wire and interface references.
pub(super) async fn validate_topology(
    txn: &DatabaseTransaction,
    topology: &LanTopology,
) -> Result<(), DbError> {
    validate_ownership(txn, topology).await?;
    let mut ids = HashSet::new();
    let mut vids = HashMap::new();
    if !topology.networks.is_empty() {
        let wire = wire_vids(txn).await?;
        for network in &topology.networks {
            network.validate()?;
            if !ids.insert(network.id) {
                return Err(reject(Error::DuplicateId { id: network.id }));
            }
            check_interface(txn, network).await?;
            let Some(vid) = network.vid() else { continue };
            if let Some(owner) = vids.insert(vid, &network.name) {
                return Err(reject(Error::VidInUse { vid, owner: owner.clone() }));
            }
            check_wire_vid(&wire, vid)?;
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
            vid: row.vid.unwrap_or_default(),
            iface_name: row.iface_name.unwrap_or_else(|| svi_name(row.vid.unwrap_or_default())),
        }
    }
}

/// A LAN can consume the same PD parent in several prefix groups. Report it once,
/// including disabled services, and use the UUID even if its network is missing.
pub(crate) async fn pd_parent_references(
    db: &impl sea_orm::ConnectionTrait,
    link: DBId,
) -> Result<Vec<String>, DbError> {
    use landscape_common::domain::lan::ipv6::{LanIPv6ServiceConfigV2, PrefixParentSource};

    let mut ids = Vec::new();
    for row in ipv6::Entity::find().all(db).await.map_err(DbError::database)? {
        let service = LanIPv6ServiceConfigV2::try_from_model(row)?;
        if service.config.prefix_groups.iter().any(|group| {
            matches!(group.parent, PrefixParentSource::Pd { link_id, .. } if link_id == link)
        }) {
            ids.push(service.lan_network_id);
        }
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let names: HashMap<_, _> = network::Entity::find()
        .filter(network::Column::Id.is_in(ids.iter().copied()))
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(LanInterface::from)
        .map(|lan| (lan.id, if lan.name.is_empty() { lan.iface_name } else { lan.name }))
        .collect();
    Ok(ids
        .into_iter()
        .map(|id| {
            let name = names.get(&id).cloned().unwrap_or_else(|| id.to_string());
            format!("LAN IPv6 PD {name}")
        })
        .collect())
}

impl LanNetworkRepository {
    /// Only the original managed bridges may be adopted without a Linux link group.
    pub async fn pending_legacy_bridges(&self) -> Result<HashMap<DBId, String>, DbError> {
        use sea_orm::{
            ConnectionTrait,
            sea_query::{Alias, Expr, Query},
        };
        let query = Query::select()
            .columns(["id", "iface_name"].map(Alias::new))
            .from(Alias::new("lan_legacy_bridges"))
            .and_where(Expr::col(Alias::new("adoption_pending")).eq(true))
            .to_owned();
        self.db
            .query_all(self.db.get_database_backend().build(&query))
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(|row| {
                Ok((
                    row.try_get_by_index(0).map_err(DbError::database)?,
                    row.try_get_by_index(1).map_err(DbError::database)?,
                ))
            })
            .collect()
    }

    /// The migration is the sole producer. A successful startup also retires
    /// unused grants for networks removed or replaced by a snapshot.
    pub async fn finish_legacy_adoption(&self) -> Result<(), DbError> {
        use sea_orm::{
            ConnectionTrait,
            sea_query::{Alias, Expr, Query},
        };
        let query = Query::update()
            .table(Alias::new("lan_legacy_bridges"))
            .value(Alias::new("adoption_pending"), false)
            .and_where(Expr::col(Alias::new("adoption_pending")).eq(true))
            .to_owned();
        self.db
            .execute(self.db.get_database_backend().build(&query))
            .await
            .map_err(DbError::database)?;
        Ok(())
    }

    /// Preflight before removing a kernel device. The write transaction repeats this check.
    pub async fn ensure_iface_deletable(&self, name: &str) -> Result<(), DbError> {
        check_iface_delete(&self.db, name).await
    }

    pub async fn has_direct_binding(&self, name: &str) -> Result<bool, DbError> {
        Ok(network::Entity::find()
            .filter(network::Column::IfaceName.eq(name))
            .filter(network::Column::CreateBridge.eq(false))
            .one(&self.db)
            .await
            .map_err(DbError::database)?
            .is_some())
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
