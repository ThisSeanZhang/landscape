use sea_orm_migration::{prelude::*, schema::*};

use crate::tables::wan_link::WanLinks;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("wan_links", "vlan").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(WanLinks::Table)
                        .add_column(
                            json(WanLinks::Vlan)
                                .not_null()
                                .default(serde_json::json!({"t": "none"})),
                        )
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_column("wan_links", "vlan").await? {
            manager
                .alter_table(
                    Table::alter().table(WanLinks::Table).drop_column(WanLinks::Vlan).to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm_migration::sea_orm::{ConnectionTrait, Database, DbBackend, Statement};

    use super::*;

    async fn test_db() -> sea_orm_migration::sea_orm::DatabaseConnection {
        let database = Database::connect("sqlite::memory:").await.unwrap();
        database
            .execute_unprepared(
                r#"
                CREATE TABLE wan_links (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL DEFAULT '',
                    attach_iface_name TEXT NOT NULL,
                    link_chain_id INTEGER NOT NULL DEFAULT 0,
                    kind TEXT NOT NULL,
                    v4 TEXT NOT NULL,
                    pd TEXT NOT NULL,
                    nat TEXT NOT NULL,
                    firewall TEXT NOT NULL,
                    mss TEXT NOT NULL,
                    health_check TEXT NOT NULL DEFAULT '{}',
                    update_at REAL NOT NULL DEFAULT 0
                );
                "#,
            )
            .await
            .unwrap();
        database
    }

    #[tokio::test]
    async fn adds_vlan_column_with_none_default_and_is_idempotent() {
        let db = test_db().await;
        db.execute_unprepared(
            r#"
            INSERT INTO wan_links (id, name, attach_iface_name, link_chain_id, kind, v4, pd, nat, firewall, mss, health_check, update_at)
            VALUES ('11111111-1111-1111-1111-111111111111', 'wan0', 'eth0', 1, '{"t":"ethernet"}', '{}', '{}', '{}', '{}', '{}', '{}', 0);
            "#,
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();
        Migration.up(&manager).await.unwrap();
        assert!(manager.has_column("wan_links", "vlan").await.unwrap());

        let row = db
            .query_one(Statement::from_string(DbBackend::Sqlite, "SELECT vlan FROM wan_links"))
            .await
            .unwrap()
            .unwrap();
        let vlan_str: String = row.try_get_by_index(0).unwrap();
        let val: serde_json::Value = serde_json::from_str(&vlan_str).unwrap();
        assert_eq!(val, serde_json::json!({"t": "none"}));
    }
}
