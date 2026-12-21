use sea_orm_migration::sea_orm::{ConnectionTrait, Statement};
use sea_orm_migration::{prelude::*, schema::json};
use serde_json::Value;
use uuid::Uuid;

use crate::tables::wan_link::WanLinks;

#[derive(DeriveMigrationName)]
pub struct Migration;

async fn convert(manager: &SchemaManager<'_>, up: bool) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let backend = manager.get_database_backend();
    let old = || vec![WanLinks::Kind, WanLinks::V4, WanLinks::Pd];
    let new = || vec![WanLinks::Session];
    let (add, drop) = if up { (new(), old()) } else { (old(), new()) };
    for col in add {
        manager
            .alter_table(
                Table::alter()
                    .table(WanLinks::Table)
                    .add_column(json(col).not_null().default(serde_json::json!({})))
                    .to_owned(),
            )
            .await?;
    }
    let columns = if up { "kind, v4, pd" } else { "session" };
    let rows = db
        .query_all(Statement::from_string(backend, format!("SELECT id, {columns} FROM wan_links")))
        .await?;
    for row in rows {
        let id: Uuid = row.try_get("", "id")?;
        let mut update = Query::update();
        update.table(WanLinks::Table).and_where(Expr::col(WanLinks::Id).eq(id));
        if up {
            let kind: Value = row.try_get("", "kind")?;
            let v4: Value = row.try_get("", "v4")?;
            let pd: Value = row.try_get("", "pd")?;
            update
                .value(WanLinks::Session, serde_json::json!({ "kind": kind, "v4": v4, "pd": pd }));
        } else {
            let session: Value = row.try_get("", "session")?;
            for (col, key, default) in [
                (WanLinks::Kind, "kind", serde_json::json!({"t":"ethernet"})),
                (WanLinks::V4, "v4", serde_json::json!({"enable":false, "model":{"t":"nothing"}})),
                (
                    WanLinks::Pd,
                    "pd",
                    serde_json::json!({"enable":false, "mac":"00:00:00:00:00:00"}),
                ),
            ] {
                update.value(
                    col,
                    session.get(key).filter(|v| !v.is_null()).cloned().unwrap_or(default),
                );
            }
        }
        db.execute(backend.build(&update)).await?;
    }
    for col in drop {
        manager
            .alter_table(Table::alter().table(WanLinks::Table).drop_column(col).to_owned())
            .await?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        convert(manager, true).await
    }
    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        convert(manager, false).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm_migration::sea_orm::{Database, DbBackend};

    #[tokio::test]
    async fn preserves_disabled_ipv4_and_saved_pd_preferences() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let manager = SchemaManager::new(&db);
        db.execute_unprepared("CREATE TABLE wan_links(id BLOB PRIMARY KEY, kind JSON, v4 JSON, pd JSON, link_chain_id INTEGER UNIQUE)").await.unwrap();
        for (idx, kind) in ["pppd", "pppoe_native", "ethernet"].iter().enumerate() {
            db.execute(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO wan_links VALUES (?, ?, ?, ?, ?)",
                [
                    Uuid::from_u128(idx as u128).into(),
                    serde_json::json!({"t": kind}).into(),
                    serde_json::json!({"enable":false}).into(),
                    serde_json::json!({"enable":true, "expected_pd_len":60}).into(),
                    (idx as i32 + 1).into(),
                ],
            ))
            .await
            .unwrap();
        }
        Migration.up(&manager).await.unwrap();
        let rows = db
            .query_all(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT session FROM wan_links ORDER BY link_chain_id",
            ))
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        for row in &rows {
            let value: Value = row.try_get("", "session").unwrap();
            assert_eq!(value["v4"]["enable"], false);
            assert_eq!(value["pd"]["enable"], true);
            assert_eq!(value["pd"]["expected_pd_len"], 60);
        }
        db.execute_unprepared("UPDATE wan_links SET session = '{}' WHERE link_chain_id = 3")
            .await
            .unwrap();
        Migration.down(&manager).await.unwrap();
        let row = db
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT kind,v4,pd FROM wan_links WHERE link_chain_id = 3",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<Value>("", "kind").unwrap()["t"], "ethernet");
        assert_eq!(row.try_get::<Value>("", "v4").unwrap()["model"]["t"], "nothing");
        assert_eq!(row.try_get::<Value>("", "pd").unwrap()["mac"], "00:00:00:00:00:00");
        assert!(manager.has_column("wan_links", "v4").await.unwrap());
        assert!(!manager.has_column("wan_links", "session").await.unwrap());
    }
}
