use std::collections::{HashMap, HashSet};

use landscape_common::database::error::DbError;
use landscape_common::domain::iface::{
    CreateDevType, IfaceConfigError, IfaceZoneType, NetworkIfaceConfig,
};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};

use crate::iface::entity::Column;
use crate::provider::SnapshotError;
use crate::repository::TryFromModel;
use crate::validator::reject;

use super::entity::{NetIfaceConfigActiveModel, NetIfaceConfigEntity, NetIfaceConfigModel};

fn check_parent(parent: &NetworkIfaceConfig) -> Result<(), DbError> {
    if !matches!(parent.create_dev_type, CreateDevType::NoNeedToCreate) {
        return Err(reject(IfaceConfigError::InvalidVlanParent { name: parent.name.clone() }));
    }
    if parent.zone_type == IfaceZoneType::Wan || parent.controller_name.is_some() {
        return Err(reject(IfaceConfigError::VlanParentZone { name: parent.name.clone() }));
    }
    Ok(())
}

/// A parent may be unmanaged or offline. Validate the full snapshot independent of row order.
pub(crate) fn validate_vlan_parents(
    cfg: &landscape_common::domain::init::InitConfig,
) -> Result<HashSet<&str>, SnapshotError> {
    let by_name: HashMap<_, _> = cfg.ifaces.iter().map(|i| (i.name.as_str(), i)).collect();
    let mut vlans = HashSet::new();
    let mut tags = HashSet::new();
    for (i, iface) in cfg.ifaces.iter().enumerate() {
        let CreateDevType::Vlan { parent_iface_name, vlan_id } = &iface.create_dev_type else {
            continue;
        };
        let at = |e| SnapshotError::at(format!("ifaces[{i}].create_dev_type"), e);
        let name = parent_iface_name.as_str();
        if let Some(parent) = by_name.get(name) {
            check_parent(parent).map_err(at)?;
        }
        if cfg.wan_links.iter().any(|l| l.attach_iface_name == name)
            || cfg.route_wans.iter().any(|route| route.iface_name == name)
        {
            return Err(at(reject(IfaceConfigError::VlanParentZone { name: name.into() })));
        }
        if !tags.insert((name, vlan_id)) {
            return Err(at(reject(IfaceConfigError::VlanAlreadyExists {
                name: iface.name.clone(),
            })));
        }
        vlans.insert(iface.name.as_str());
    }
    Ok(vlans)
}

pub(crate) async fn check_no_vlan_children(
    db: &impl sea_orm::ConnectionTrait,
    blocked: impl Fn(&str) -> bool + Send,
) -> Result<(), DbError> {
    use sea_orm::QuerySelect;
    let rows = NetIfaceConfigEntity::find()
        .select_only()
        .columns([Column::Name, Column::CreateDevType])
        .into_tuple::<(String, crate::DBJson)>()
        .all(db)
        .await
        .map_err(DbError::database)?;
    for (child, kind) in rows {
        if let CreateDevType::Vlan { parent_iface_name, .. } =
            crate::repository::decode_json(kind, "create_dev_type")?
            && blocked(&parent_iface_name)
        {
            return Err(reject(IfaceConfigError::HasVlanChildren {
                name: parent_iface_name,
                child,
            }));
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct NetIfaceRepository {
    db: DatabaseConnection,
}

impl NetIfaceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn ensure_no_vlan_children(&self, name: &str) -> Result<(), DbError> {
        check_no_vlan_children(&self.db, |parent| parent == name).await
    }

    pub async fn ensure_vlan_parent(&self, name: &str) -> Result<(), DbError> {
        if let Some(row) =
            NetIfaceConfigEntity::find_by_id(name).one(&self.db).await.map_err(DbError::database)?
        {
            check_parent(&NetworkIfaceConfig::try_from_model(row)?)?;
        }
        crate::lan_network::repository::check_vlan_parent_bridge(&self.db, name).await
    }

    pub async fn get_all_wan_iface(&self) -> Result<Vec<NetworkIfaceConfig>, DbError> {
        use crate::repository::{Repository, TryFromModel};
        let result = NetIfaceConfigEntity::find()
            .filter(Column::ZoneType.eq("wan"))
            .all(self.db())
            .await
            .map_err(DbError::database)?;

        result.into_iter().map(NetworkIfaceConfig::try_from_model).collect()
    }
}

crate::impl_repository!(
    NetIfaceRepository,
    NetIfaceConfigModel,
    NetIfaceConfigEntity,
    NetIfaceConfigActiveModel,
    NetworkIfaceConfig,
    String
);

#[async_trait::async_trait]
impl crate::validator::RepoValidator<NetworkIfaceConfig> for NetIfaceRepository {
    async fn check_zone(
        &self,
        _: &sea_orm::DatabaseTransaction,
        _: &NetworkIfaceConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        config: &mut NetworkIfaceConfig,
    ) -> Result<(), DbError> {
        if let CreateDevType::Vlan { vlan_id, parent_iface_name } = &config.create_dev_type {
            crate::lan_network::repository::check_lan_vid(txn, *vlan_id, None).await?;
            let mut parent = None;
            let mut clearing_existing = false;
            for row in NetIfaceConfigEntity::find().all(txn).await.map_err(DbError::database)? {
                let other = NetworkIfaceConfig::try_from_model(row)?;
                if other.name == config.name {
                    // Let users unassign and remove a legacy child without first
                    // deleting the services on its already-assigned parent.
                    clearing_existing = config.zone_type == IfaceZoneType::Undefined
                        && other.zone_type != IfaceZoneType::Undefined
                        && other.create_dev_type == config.create_dev_type;
                } else if other.name == *parent_iface_name {
                    parent = Some(other);
                } else if other.create_dev_type == config.create_dev_type {
                    return Err(reject(IfaceConfigError::VlanAlreadyExists { name: other.name }));
                } else if matches!(&other.create_dev_type, CreateDevType::Vlan { parent_iface_name, .. } if parent_iface_name == &config.name)
                {
                    return Err(reject(IfaceConfigError::HasVlanChildren {
                        name: config.name.clone(),
                        child: other.name,
                    }));
                }
            }
            if !clearing_existing {
                if let Some(parent) = parent {
                    check_parent(&parent)?;
                }
                crate::lan_network::repository::check_vlan_parent_bridge(txn, parent_iface_name)
                    .await?;
            }
        } else if config.zone_type == IfaceZoneType::Wan
            || config.controller_name.is_some()
            || !matches!(config.create_dev_type, CreateDevType::NoNeedToCreate)
        {
            check_no_vlan_children(txn, |parent| parent == config.name).await?;
        }
        crate::lan_network::repository::check_iface_memberships(txn, config).await
    }

    async fn before_delete(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        old: &NetworkIfaceConfig,
    ) -> Result<(), DbError> {
        crate::lan_network::repository::check_iface_delete(txn, &old.name).await
    }
}
