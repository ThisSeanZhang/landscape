use landscape_common::database::error::DbError;
use sea_orm::{DatabaseConnection, EntityTrait, QuerySelect};

use crate::{
    DBJson,
    iface::entity::{Column, NetIfaceConfigEntity},
    rollback_guard::PreRollbackGuard,
};

const IFACE_CREATE_DEV_TYPE_JSON_MIGRATION: &str = "m20261204_000000_iface_create_dev_type_json";

pub(crate) struct IfaceRollbackGuard;

#[async_trait::async_trait]
impl PreRollbackGuard for IfaceRollbackGuard {
    async fn check(
        &self,
        db: &DatabaseConnection,
        pending_migrations: &[String],
    ) -> Result<(), DbError> {
        if !pending_migrations.iter().any(|name| name == IFACE_CREATE_DEV_TYPE_JSON_MIGRATION) {
            return Ok(());
        }

        let mut vlan_names: Vec<String> = NetIfaceConfigEntity::find()
            .select_only()
            .column(Column::Name)
            .column(Column::CreateDevType)
            .into_tuple::<(String, DBJson)>()
            .all(db)
            .await?
            .into_iter()
            .filter(|(_, create_dev_type)| {
                create_dev_type.get("t").and_then(serde_json::Value::as_str) == Some("vlan")
            })
            .map(|(name, _)| name)
            .collect();

        if vlan_names.is_empty() {
            return Ok(());
        }
        vlan_names.sort();
        Err(DbError::Internal(format!(
            "Cannot roll back '{}' while managed VLAN interface(s) exist: {}. Delete those VLAN interfaces before rolling back.",
            IFACE_CREATE_DEV_TYPE_JSON_MIGRATION,
            vlan_names.join(", ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::{
        database::store::ConfigStore,
        domain::iface::{IfaceZoneType, NetworkIfaceConfig, VlanProto},
        system::config::StoreRuntimeConfig,
    };
    use migration::{Migrator, sea_orm::ConnectOptions};
    use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};

    use super::*;
    use crate::{
        iface::repository::NetIfaceRepository,
        provider::{LandscapeDBServiceProvider, db_action},
        rollback::{RollbackPlan, applied_migration_names, execute_rollback_plan},
    };

    #[tokio::test]
    async fn guard_ignores_unrelated_pending_migrations() {
        let mut opt: ConnectOptions = "sqlite::memory:".into();
        opt.max_connections(1);
        let db = Database::connect(opt).await.unwrap();
        let pending = vec!["m20261127_000001_flow_balance_mode".to_string()];
        IfaceRollbackGuard.check(&db, &pending).await.unwrap();
    }

    #[tokio::test]
    async fn execute_rollback_plan_past_iface_json_rejects_vlan_rows_until_deleted() {
        let mut opt: ConnectOptions = "sqlite::memory:".into();
        opt.max_connections(1);
        let database = Database::connect(opt).await.unwrap();
        migration::runner::up_transactional::<Migrator, _>(&database, None).await.unwrap();

        let store = NetIfaceRepository::new(database.clone());
        store
            .checked_upsert(NetworkIfaceConfig::crate_bridge(
                "br_lan".to_string(),
                Some(IfaceZoneType::Lan),
            ))
            .await
            .unwrap();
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

        let applied = applied_migration_names(&database).await.unwrap();
        let iface_idx = applied
            .iter()
            .position(|name| name == IFACE_CREATE_DEV_TYPE_JSON_MIGRATION)
            .expect("iface json migration must be applied");
        let expected_head_after = applied[iface_idx - 1].clone();
        let rollback_migrations: Vec<String> = applied[iface_idx..].iter().rev().cloned().collect();
        let steps = rollback_migrations.len() as u32;

        let plan_past_iface_json = RollbackPlan {
            current_release_label: "test-head".to_string(),
            current_head: applied.last().unwrap().clone(),
            target_label: "before iface create_dev_type json".to_string(),
            target_version: "0.28.3",
            target_head: "m20261127_000001_flow_balance_mode",
            steps,
            rollback_migrations,
        };

        let err = execute_rollback_plan(&database, &plan_past_iface_json).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("eth1.105"), "expected blocking VLAN name in error: {msg}");
        assert!(
            msg.contains(IFACE_CREATE_DEV_TYPE_JSON_MIGRATION),
            "expected migration name in error: {msg}"
        );
        // Schema head and VLAN row remain intact on rejection.
        assert_eq!(applied_migration_names(&database).await.unwrap(), applied);
        assert!(store.find_by_id("eth1.105".to_string()).await.unwrap().is_some());

        // Once managed VLAN rows are removed, rollback succeeds and preserves legacy strings.
        store.delete_and_get("eth1.105".to_string()).await.unwrap();
        execute_rollback_plan(&database, &plan_past_iface_json).await.unwrap();
        assert_eq!(
            applied_migration_names(&database).await.unwrap().last().map(String::as_str),
            Some(expected_head_after.as_str())
        );
        let br_row = database
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT create_dev_type FROM net_iface_configs WHERE name = 'br_lan'".to_string(),
            ))
            .await
            .unwrap()
            .unwrap();
        let br_raw: String = br_row.try_get("", "create_dev_type").unwrap();
        assert_eq!(br_raw, "bridge");
    }

    #[tokio::test]
    async fn step_rollback_db_action_rejects_vlan_rows_until_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("step-rollback.db");
        let cfg = StoreRuntimeConfig {
            database_path: format!("sqlite://{}?mode=rwc", db_path.display()),
        };

        let provider = LandscapeDBServiceProvider::new(&cfg).await.unwrap();
        let store = provider.iface_store();
        store
            .checked_upsert(NetworkIfaceConfig::crate_vlan(
                "eth1.200".to_string(),
                "eth1".to_string(),
                200,
                VlanProto::Ieee8021Ad,
                Some(IfaceZoneType::Wan),
            ))
            .await
            .unwrap();

        let applied = applied_migration_names(&provider.database()).await.unwrap();
        let iface_idx = applied
            .iter()
            .position(|name| name == IFACE_CREATE_DEV_TYPE_JSON_MIGRATION)
            .expect("iface json migration must be applied");
        let steps = (applied.len() - iface_idx) as u32;

        let err = db_action(&cfg, &true, &steps).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("eth1.200"), "expected blocking VLAN name in error: {msg}");
        assert!(
            msg.contains(IFACE_CREATE_DEV_TYPE_JSON_MIGRATION),
            "expected migration name in error: {msg}"
        );
        assert_eq!(applied_migration_names(&provider.database()).await.unwrap(), applied);

        store.delete_and_get("eth1.200".to_string()).await.unwrap();
        db_action(&cfg, &true, &steps).await.unwrap();
        let applied_after = applied_migration_names(&provider.database()).await.unwrap();
        assert!(!applied_after.iter().any(|name| name == IFACE_CREATE_DEV_TYPE_JSON_MIGRATION));
        assert_eq!(applied_after.len(), iface_idx);
    }
}
