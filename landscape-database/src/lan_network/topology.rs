use landscape_common::database::{error::DbError, store::Change, validator::ValidatableConfig};
use landscape_common::domain::{
    device::EnrolledDevice,
    lan::{
        dhcpv4::config::DHCPv4ServiceConfig,
        network::{
            LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError,
            validate_iface_modes,
        },
    },
};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder, TransactionTrait,
};
use std::collections::BTreeMap;

use super::{
    LanTopology, entity as network, member,
    repository::{LanNetworkMemberRepository, LanNetworkRepository, check_member, require_network},
};
use crate::{
    DBId,
    dhcp_v4_server::entity as dhcp,
    enrolled_device::entity as device,
    lan_ipv6_v2::entity as ipv6,
    repository::TryFromModel,
    static_route::entity as route,
    validator::reject,
    writer::{StoreWriter, UpsertErr, txn_retry_loop},
};

pub(super) async fn read_topology(txn: &DatabaseTransaction) -> Result<LanTopology, DbError> {
    // Stable order for the UI, independent of insertion order.
    let networks = network::Entity::find()
        .order_by_asc(network::Column::Vid)
        .all(txn)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(LanNetworkConfig::try_from_model)
        .collect::<Result<_, _>>()?;
    let members = member::Entity::find()
        .order_by_asc(member::Column::LanNetworkId)
        .order_by_asc(member::Column::IfaceName)
        .all(txn)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(LanNetworkMemberConfig::try_from_model)
        .collect::<Result<_, _>>()?;
    Ok(LanTopology { networks, members })
}

/// Runtime cleanup needs the resolved name even after deleting the network.
pub struct DeletedLanNetwork {
    pub id: DBId,
    pub iface_name: String,
    pub dhcp: Option<DHCPv4ServiceConfig>,
    pub devices: Vec<Change<EnrolledDevice>>,
}

impl LanNetworkRepository {
    /// Read both tables before releasing the snapshot. Never hold a database
    /// transaction open while applying the resulting plan over Netlink.
    pub async fn topology(&self) -> Result<LanTopology, DbError> {
        let txn = self.db.begin().await.map_err(DbError::database)?;
        let topology = read_topology(&txn).await?;
        txn.commit().await.map_err(DbError::database)?;
        Ok(topology)
    }

    /// An editor holding a deleted UUID must never recreate the network.
    pub async fn update_network(
        &self,
        config: LanNetworkConfig,
    ) -> Result<LanNetworkConfig, DbError> {
        config.validate()?;
        let config = &config;
        txn_retry_loop!(self, |txn| async move {
            require_network(txn, config.id).await?;
            let change = StoreWriter::<network::Entity, LanNetworkConfig>::checked_upsert_in_tx(
                txn,
                self,
                config.clone(),
            )
            .await?;
            Ok(change.new)
        })
    }

    pub async fn delete_network(&self, id: DBId) -> Result<DeletedLanNetwork, DbError> {
        txn_retry_loop!(self, |txn| async move {
            let row = network::Entity::find_by_id(id)
                .one(txn)
                .await?
                .ok_or_else(|| reject(LanNetworkConfigError::UnknownNetwork { id }))?;
            let deleted = clear_dependencies(txn, &LanNetworkConfig::try_from_model(row)?).await?;
            network::Entity::delete_by_id(id).exec(txn).await?;
            Ok(deleted)
        })
    }
}

impl LanNetworkMemberRepository {
    pub async fn members(&self, id: DBId) -> Result<Vec<LanNetworkMemberConfig>, DbError> {
        let txn = self.db.begin().await.map_err(DbError::database)?;
        require_network(&txn, id).await?;
        let rows = member::Entity::find()
            .filter(member::Column::LanNetworkId.eq(id))
            .order_by_asc(member::Column::IfaceName)
            .all(&txn)
            .await
            .map_err(DbError::database)?;
        txn.commit().await.map_err(DbError::database)?;
        rows.into_iter().map(LanNetworkMemberConfig::try_from_model).collect()
    }

    /// A missing version creates a membership. A versioned write must match
    /// an existing row, including when racing with a removal.
    pub async fn save_member(
        &self,
        id: DBId,
        iface_name: String,
        tagged: bool,
        version: Option<f64>,
    ) -> Result<LanNetworkMemberConfig, DbError> {
        let config = LanNetworkMemberConfig {
            lan_network_id: id,
            iface_name,
            tagged,
            update_at: version.unwrap_or_default(),
        };
        config.validate()?;
        let config = &config;
        txn_retry_loop!(self, |txn| async move {
            let change =
                StoreWriter::<member::Entity, LanNetworkMemberConfig>::checked_upsert_in_tx(
                    txn,
                    self,
                    config.clone(),
                )
                .await?;
            if change.old.is_some() != version.is_some() {
                return Err(UpsertErr::Conflict);
            }
            Ok(change.new)
        })
    }
}

pub(super) async fn clear_dependencies(
    txn: &DatabaseTransaction,
    old: &LanNetworkConfig,
) -> Result<DeletedLanNetwork, DbError> {
    super::detach::retire(txn, old, None).await?;
    let iface_name = old.iface_name();
    let dhcp = dhcp::Entity::find_by_id(old.id)
        .one(txn)
        .await
        .map_err(DbError::database)?
        .map(DHCPv4ServiceConfig::try_from_model)
        .transpose()?;
    // Keep device identities and static assignments for the operator to
    // reassign. Bump versions so stale editors cannot restore deleted IDs.
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, IntoActiveModel};
    let now = landscape_common::utils::time::get_f64_timestamp();
    let mut devices = Vec::new();
    for row in device::Entity::find()
        .filter(device::Column::LanNetworkId.eq(old.id))
        .all(txn)
        .await
        .map_err(DbError::database)?
    {
        let timestamp = now.max(row.update_at + 1.0);
        let old_device = EnrolledDevice::try_from_model(row.clone())?;
        let mut device = row.into_active_model();
        device.lan_network_id = Set(None);
        device.update_at = Set(timestamp);
        let updated = device.update(txn).await.map_err(DbError::database)?;
        devices.push(Change {
            old: Some(old_device),
            new: EnrolledDevice::try_from_model(updated)?,
        });
    }
    dhcp::Entity::delete_by_id(old.id).exec(txn).await.map_err(DbError::database)?;
    ipv6::Entity::delete_by_id(old.id).exec(txn).await.map_err(DbError::database)?;
    route::Entity::update_many()
        .col_expr(
            route::Column::LanNetworkId,
            sea_orm::sea_query::Expr::val(Option::<DBId>::None).into(),
        )
        .col_expr(route::Column::UpdateAt, sea_orm::sea_query::Expr::val(now).into())
        .filter(route::Column::LanNetworkId.eq(old.id))
        .exec(txn)
        .await
        .map_err(DbError::database)?;
    member::Entity::delete_many()
        .filter(member::Column::LanNetworkId.eq(old.id))
        .exec(txn)
        .await
        .map_err(DbError::database)?;
    Ok(DeletedLanNetwork { id: old.id, iface_name, dhcp, devices })
}

impl LanNetworkMemberRepository {
    pub async fn iface_memberships(
        &self,
        name: &str,
    ) -> Result<Vec<LanNetworkMemberConfig>, DbError> {
        member::Entity::find()
            .filter(member::Column::IfaceName.eq(name))
            .order_by_asc(member::Column::LanNetworkId)
            .all(&self.db)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(LanNetworkMemberConfig::try_from_model)
            .collect()
    }

    /// Check the entire original set so that additions by another editor
    /// cannot be deleted implicitly. Release the previous PVID first.
    pub async fn replace_iface_memberships(
        &self,
        name: &str,
        versions: &BTreeMap<DBId, f64>,
        tagged: &BTreeMap<DBId, bool>,
    ) -> Result<Vec<LanNetworkMemberConfig>, DbError> {
        type Writer<'a> = StoreWriter<'a, member::Entity, LanNetworkMemberConfig>;
        txn_retry_loop!(self, |txn| async move {
            let current =
                member::Entity::find().filter(member::Column::IfaceName.eq(name)).all(txn).await?;
            if current.len() != versions.len()
                || current.iter().any(|m| versions.get(&m.lan_network_id) != Some(&m.update_at))
            {
                return Err(UpsertErr::Conflict);
            }
            // An interface at capacity can swap its PVID with a tagged LAN. Check the final
            // set once, before the old PVID is temporarily promoted to tagged.
            validate_iface_modes(name, tagged.values().copied()).map_err(reject)?;
            for m in &current {
                if !tagged.contains_key(&m.lan_network_id) {
                    Writer::delete_and_get_in_tx(txn, self, (m.lan_network_id, name.to_owned()))
                        .await?;
                }
            }
            let mut result = BTreeMap::new();
            for mode in [true, false] {
                for (&id, &is_tagged) in tagged {
                    if mode != is_tagged {
                        continue;
                    }
                    if let Some(old) =
                        current.iter().find(|m| m.lan_network_id == id && m.tagged == mode)
                    {
                        result.insert(id, LanNetworkMemberConfig::try_from_model(old.clone())?);
                        continue;
                    }
                    let config = LanNetworkMemberConfig {
                        lan_network_id: id,
                        iface_name: name.to_owned(),
                        tagged: mode,
                        update_at: versions.get(&id).copied().unwrap_or_default(),
                    };
                    config.validate().map_err(DbError::from)?;
                    check_member(txn, &config).await?;
                    // Versions and modes were checked for the whole interface in this transaction.
                    let change = Writer::upsert_in_tx(txn, config).await?;
                    result.insert(id, change.new);
                }
            }
            super::repository::validate_ownership(txn, &read_topology(txn).await?).await?;
            Ok(result.into_values().collect())
        })
    }
}
