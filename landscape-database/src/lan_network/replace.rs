//! Whole-topology edits use one revision across LANs and memberships.
//! Validation and writes share the SQLite snapshot, including on a WAL retry.
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::hash::Hash;

use landscape_common::database::{error::DbError, repository::LandscapeDBStore};
use landscape_common::domain::lan::network::{
    LanTopologySnapshot, ReplaceLanTopology, error::LanNetworkConfigError,
};
use landscape_common::utils::time::get_f64_timestamp;
use sea_orm::{DatabaseTransaction, EntityTrait, TransactionTrait};
use sha2::{Digest, Sha256};

use super::{
    DeletedLanNetwork, LanTopology, entity as network, member,
    repository::{LanNetworkRepository, validate_topology},
    topology::{clear_dependencies, read_topology},
};
use crate::{validator::reject, writer::txn_retry_loop};

fn snapshot(topology: LanTopology) -> Result<LanTopologySnapshot, DbError> {
    let bytes = serde_json::to_vec(&topology).map_err(DbError::database)?;
    let mut revision = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(revision, "{byte:02x}").unwrap();
    }
    Ok(LanTopologySnapshot { revision, topology })
}

async fn check_replacement(
    txn: &DatabaseTransaction,
    request: &ReplaceLanTopology,
) -> Result<LanTopology, DbError> {
    let current = snapshot(read_topology(txn).await?)?;
    if current.revision != request.revision {
        return Err(DbError::Conflict);
    }
    validate_topology(txn, &request.topology).await?;
    let keep: HashSet<_> = request.topology.networks.iter().map(|n| n.id).collect();
    let removed: HashSet<_> =
        current.topology.networks.iter().map(|n| n.id).filter(|id| !keep.contains(id)).collect();
    if removed.len() != request.delete_ids.len()
        || removed != request.delete_ids.iter().copied().collect()
    {
        return Err(reject(LanNetworkConfigError::DeleteMismatch));
    }
    Ok(current.topology)
}

/// Release changed keys together before inserting their replacements so the
/// unique VID and native-port indexes never observe half of a swap.
fn changes<K: Eq + Hash, T: LandscapeDBStore<K> + PartialEq + Clone>(
    old: &[T],
    desired: &[T],
) -> (Vec<K>, Vec<T>) {
    let mut previous: HashMap<_, _> = old.iter().map(|row| (row.get_id(), row)).collect();
    let mut writes = Vec::new();
    let now = get_f64_timestamp();
    for mut row in desired.iter().cloned() {
        if let Some(saved) = previous.get(&row.get_id()) {
            row.set_update_at(saved.get_update_at());
            if &row == *saved {
                previous.remove(&row.get_id());
                continue;
            }
            row.set_update_at(saved.next_update_at(now));
        } else {
            row.set_update_at(now);
        }
        writes.push(row);
    }
    (previous.into_keys().collect(), writes)
}

impl LanNetworkRepository {
    pub async fn topology_snapshot(&self) -> Result<LanTopologySnapshot, DbError> {
        snapshot(self.topology().await?)
    }

    pub async fn validate_replacement(&self, request: &ReplaceLanTopology) -> Result<(), DbError> {
        let txn = self.db.begin().await.map_err(DbError::database)?;
        check_replacement(&txn, request).await?;
        txn.commit().await.map_err(DbError::database)
    }

    pub async fn replace_topology(
        &self,
        request: &ReplaceLanTopology,
    ) -> Result<(LanTopologySnapshot, Vec<DeletedLanNetwork>), DbError> {
        txn_retry_loop!(self, |txn| async move {
            let current = check_replacement(txn, request).await?;
            let (remove_members, members) = changes(&current.members, &request.topology.members);
            let (remove_networks, networks) =
                changes(&current.networks, &request.topology.networks);
            for key in remove_members {
                member::Entity::delete_by_id(key).exec(txn).await?;
            }
            // Services and devices reference stable UUIDs. Only explicit removals
            // cascade, even when two LANs trade their VIDs in this transaction.
            let mut deleted = Vec::new();
            for old in &current.networks {
                if request.delete_ids.contains(&old.id) {
                    deleted.push(clear_dependencies(txn, old).await?);
                }
            }
            for id in remove_networks {
                network::Entity::delete_by_id(id).exec(txn).await?;
            }
            for row in networks {
                network::Entity::insert(network::ActiveModel::from(row)).exec(txn).await?;
            }
            for row in members {
                member::Entity::insert(member::ActiveModel::from(row)).exec(txn).await?;
            }
            Ok((snapshot(read_topology(txn).await?)?, deleted))
        })
    }
}
