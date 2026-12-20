use std::collections::HashSet;

use landscape_common::database::error::DbError;
use landscape_common::domain::iface::{CreateDevType, IfaceConfigError, NetworkIfaceConfig};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};

use crate::iface::entity::Column;

use super::entity::{NetIfaceConfigActiveModel, NetIfaceConfigEntity, NetIfaceConfigModel};

/// Imports can list children before their parents and bypass checked writes.
pub(crate) fn validate_vlan_parents(
    ifaces: &[NetworkIfaceConfig],
) -> Result<HashSet<&str>, DbError> {
    let vlans: HashSet<_> = ifaces
        .iter()
        .filter(|iface| matches!(iface.create_dev_type, CreateDevType::Vlan { .. }))
        .map(|iface| iface.name.as_str())
        .collect();
    for iface in ifaces {
        if let CreateDevType::Vlan { parent_iface_name, .. } = &iface.create_dev_type
            && vlans.contains(parent_iface_name.as_str())
        {
            return Err(crate::validator::reject(IfaceConfigError::InvalidVlanParent {
                name: parent_iface_name.clone(),
            }));
        }
    }
    Ok(vlans)
}

#[derive(Clone)]
pub struct NetIfaceRepository {
    db: DatabaseConnection,
}

impl NetIfaceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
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
            use crate::repository::TryFromModel;
            crate::lan_network::repository::check_lan_vid(txn, *vlan_id, None).await?;
            for row in NetIfaceConfigEntity::find()
                .filter(Column::Name.ne(&config.name))
                .all(txn)
                .await
                .map_err(DbError::database)?
            {
                let other = NetworkIfaceConfig::try_from_model(row)?;
                if let CreateDevType::Vlan { parent_iface_name: other_parent, .. } =
                    &other.create_dev_type
                    && (other.name == *parent_iface_name || *other_parent == config.name)
                {
                    return Err(crate::validator::reject(IfaceConfigError::InvalidVlanParent {
                        name: if other.name == *parent_iface_name {
                            other.name
                        } else {
                            config.name.clone()
                        },
                    }));
                }
                if other.create_dev_type == config.create_dev_type {
                    return Err(crate::validator::reject(IfaceConfigError::VlanAlreadyExists {
                        name: other.name,
                    }));
                }
            }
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
