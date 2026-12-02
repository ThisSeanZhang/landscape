use std::collections::{HashMap, HashSet};

use landscape_common::{
    database::error::DbError,
    domain::iface::{IfaceConfigError, IfaceZoneType, NetworkIfaceConfig},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
};

use crate::iface::entity::Column;
use crate::validator::{RepoValidator, ensure_no_child_vlans, reject};

use super::entity::{NetIfaceConfigActiveModel, NetIfaceConfigEntity, NetIfaceConfigModel};

#[derive(Clone)]
pub struct NetIfaceRepository {
    db: DatabaseConnection,
}

pub(crate) async fn find_child_vlans_in<C: ConnectionTrait>(
    db: &C,
    parent_name: &str,
) -> Result<Vec<NetworkIfaceConfig>, DbError> {
    let rows = NetIfaceConfigEntity::find().all(db).await?;

    Ok(rows
        .into_iter()
        .map(NetworkIfaceConfig::from)
        .filter(|cfg| cfg.vlan_config().is_some_and(|vlan| vlan.parent_dev_name == parent_name))
        .collect())
}

impl NetIfaceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn get_all_wan_iface(&self) -> Result<Vec<NetworkIfaceConfig>, DbError> {
        use crate::repository::Repository;
        let result = NetIfaceConfigEntity::find()
            .filter(Column::ZoneType.eq(IfaceZoneType::Wan))
            .all(self.db())
            .await?;

        Ok(result.into_iter().map(From::from).collect())
    }

    pub async fn find_child_vlans(
        &self,
        parent_name: &str,
    ) -> Result<Vec<NetworkIfaceConfig>, DbError> {
        use crate::repository::Repository;
        find_child_vlans_in(self.db(), parent_name).await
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
impl RepoValidator<NetworkIfaceConfig> for NetIfaceRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &NetworkIfaceConfig,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut NetworkIfaceConfig,
    ) -> Result<(), DbError> {
        let Some(vlan_cfg) = config.vlan_config() else {
            return Ok(());
        };

        let existing: Vec<NetworkIfaceConfig> =
            NetIfaceConfigEntity::find().all(txn).await?.into_iter().map(Into::into).collect();
        let mut parent_map: HashMap<String, String> = HashMap::new();
        for item in &existing {
            if item.name == config.name {
                continue;
            }
            if let Some(other_vlan) = item.vlan_config() {
                if other_vlan.parent_dev_name == vlan_cfg.parent_dev_name
                    && other_vlan.vlan_id == vlan_cfg.vlan_id
                    && other_vlan.protocol == vlan_cfg.protocol
                {
                    return Err(reject(IfaceConfigError::DuplicateVlanTuple {
                        vlan_id: vlan_cfg.vlan_id,
                        parent_dev_name: vlan_cfg.parent_dev_name.clone(),
                        existing_name: item.name.clone(),
                    }));
                }
                parent_map.insert(item.name.clone(), other_vlan.parent_dev_name.clone());
            }
        }
        parent_map.insert(config.name.clone(), vlan_cfg.parent_dev_name.clone());

        let mut seen = HashSet::new();
        let mut cursor = config.name.as_str();
        while let Some(next_parent) = parent_map.get(cursor) {
            if !seen.insert(cursor) || next_parent == &config.name {
                return Err(reject(IfaceConfigError::VlanParentCycle {
                    name: config.name.clone(),
                }));
            }
            cursor = next_parent.as_str();
        }

        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &NetworkIfaceConfig,
    ) -> Result<(), DbError> {
        ensure_no_child_vlans(txn, &old.name).await
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::{
        database::{ServiceConfigError, error::DbError, store::ConfigStore},
        domain::iface::{
            CreateDevType, IfaceConfigError, IfaceZoneType, NetworkIfaceConfig, VlanIfaceConfig,
            VlanProto,
        },
    };
    use sea_orm::{ConnectionTrait, DbBackend, Statement};

    use crate::provider::LandscapeDBServiceProvider;

    #[tokio::test]
    async fn vlan_config_persists_and_finds_children() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.iface_store();

        let outer = NetworkIfaceConfig::crate_vlan(
            "eth0.100".to_string(),
            "eth0".to_string(),
            100,
            VlanProto::Ieee8021Ad,
            Some(IfaceZoneType::Wan),
        );
        let inner = NetworkIfaceConfig::crate_vlan(
            "eth0.100.200".to_string(),
            "eth0.100".to_string(),
            200,
            VlanProto::Ieee8021Q,
            Some(IfaceZoneType::Lan),
        );

        store.checked_upsert(outer).await.unwrap();
        store.checked_upsert(inner).await.unwrap();

        let loaded = store.find_by_id("eth0.100".to_string()).await.unwrap().unwrap();
        assert_eq!(
            loaded.create_dev_type,
            CreateDevType::Vlan(VlanIfaceConfig {
                parent_dev_name: "eth0".to_string(),
                vlan_id: 100,
                protocol: VlanProto::Ieee8021Ad,
            })
        );

        let raw_row = provider
            .database()
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT create_dev_type FROM net_iface_configs WHERE name = 'eth0.100'".to_string(),
            ))
            .await
            .unwrap()
            .unwrap();
        let raw_json: String = raw_row.try_get("", "create_dev_type").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&raw_json).unwrap(),
            serde_json::json!({
                "t": "vlan",
                "parent_dev_name": "eth0",
                "vlan_id": 100,
                "protocol": "ieee8021_ad",
            })
        );

        let children = store.find_child_vlans("eth0.100").await.unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name, "eth0.100.200");
    }

    #[tokio::test]
    async fn checked_upsert_rejects_duplicate_vlan_tuple_and_parent_cycle() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = provider.iface_store();

        store
            .checked_upsert(NetworkIfaceConfig::crate_vlan(
                "eth0.100".to_string(),
                "eth0".to_string(),
                100,
                VlanProto::Ieee8021Q,
                None,
            ))
            .await
            .unwrap();

        let dup = NetworkIfaceConfig::crate_vlan(
            "vlan100".to_string(),
            "eth0".to_string(),
            100,
            VlanProto::Ieee8021Q,
            None,
        );
        assert!(matches!(
            store.checked_upsert(dup).await,
            Err(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::DuplicateVlanTuple { vlan_id: 100, .. }
            )))
        ));

        store
            .checked_upsert(NetworkIfaceConfig::crate_vlan(
                "vlan_b".to_string(),
                "eth0.100".to_string(),
                200,
                VlanProto::Ieee8021Q,
                None,
            ))
            .await
            .unwrap();

        let mut cycle_a = store.find_by_id("eth0.100".to_string()).await.unwrap().unwrap();
        cycle_a.create_dev_type = CreateDevType::Vlan(VlanIfaceConfig {
            parent_dev_name: "vlan_b".to_string(),
            vlan_id: 100,
            protocol: VlanProto::Ieee8021Q,
        });
        assert!(matches!(
            store.checked_upsert(cycle_a).await,
            Err(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::VlanParentCycle { .. }
            )))
        ));

        // Transactional before_delete hook must reject deleting outer VLAN while vlan_b depends on it.
        assert!(matches!(
            store.delete_and_get("eth0.100".to_string()).await,
            Err(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::HasChildVlans { name, child_name }
            ))) if name == "eth0.100" && child_name == "vlan_b"
        ));
        assert!(store.find_by_id("eth0.100".to_string()).await.unwrap().is_some());

        // Intra-batch cycle in checked_upsert_many rolls back the entire batch.
        let batch_a = NetworkIfaceConfig::crate_vlan(
            "batch_a".to_string(),
            "batch_b".to_string(),
            301,
            VlanProto::Ieee8021Q,
            None,
        );
        let batch_b = NetworkIfaceConfig::crate_vlan(
            "batch_b".to_string(),
            "batch_a".to_string(),
            302,
            VlanProto::Ieee8021Q,
            None,
        );
        assert!(matches!(
            store.checked_upsert_many(vec![batch_a, batch_b]).await,
            Err(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::VlanParentCycle { .. }
            )))
        ));
        assert!(store.find_by_id("batch_a".to_string()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn legacy_string_iface_rows_upgrade_and_coexist_with_vlan_rows() {
        use migration::Migrator;
        use sea_orm::{ConnectOptions, Database};

        let mut opt: ConnectOptions = "sqlite::memory:".into();
        opt.max_connections(1);
        let db = Database::connect(opt).await.unwrap();
        migration::runner::up_transactional::<Migrator, _>(&db, None).await.unwrap();
        // Roll back m20261204_000000_iface_create_dev_type_json to simulate a pre-5273b5b9 database.
        migration::runner::down_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
        db.execute_unprepared(
            r#"
            INSERT INTO net_iface_configs
                (name, update_at, create_dev_type, controller_name, zone_type, enable_in_boot, wifi_mode, xps_rps)
            VALUES
                ('br_lan', 1.0, 'bridge', NULL, 'lan', 1, 'undefined', NULL),
                ('eth1', 2.0, 'no_need_to_create', NULL, 'undefined', 1, 'undefined', NULL);
            "#,
        )
        .await
        .unwrap();

        // Upgrade via upstream m20261204_000000_iface_create_dev_type_json and add a VLAN row.
        migration::runner::up_transactional::<Migrator, _>(&db, None).await.unwrap();
        let store = super::NetIfaceRepository::new(db);
        assert_eq!(
            store.find_by_id("br_lan".to_string()).await.unwrap().unwrap().create_dev_type,
            CreateDevType::Bridge
        );
        assert_eq!(
            store.find_by_id("eth1".to_string()).await.unwrap().unwrap().create_dev_type,
            CreateDevType::NoNeedToCreate
        );

        store
            .checked_upsert(NetworkIfaceConfig::crate_vlan(
                "eth1.105".to_string(),
                "eth1".to_string(),
                105,
                VlanProto::Ieee8021Q,
                Some(IfaceZoneType::Wan),
            ))
            .await
            .unwrap();
        assert_eq!(store.find_child_vlans("eth1").await.unwrap().len(), 1);
    }
}
