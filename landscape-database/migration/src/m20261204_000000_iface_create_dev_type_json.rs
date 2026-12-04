use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, DbBackend, FromQueryResult, TransactionTrait},
};
use serde_json::{Value, json};

use crate::tables::iface::NetIfaceConfigs;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Debug, FromQueryResult)]
struct IfaceRow {
    name: String,
    update_at: f64,
    create_dev_type: String,
    controller_name: Option<String>,
    zone_type: String,
    enable_in_boot: bool,
    wifi_mode: String,
    xps_rps: Option<Value>,
}

/// Read `create_dev_type` as text regardless of the current column type.
///
/// `up` starts from the legacy string column, while `down` (or a repeated
/// `up`) sees the JSON column created by this migration. On SQLite both are
/// physically TEXT, but PostgreSQL/MySQL reject decoding a JSON column into
/// `String`, so cast to text there to keep the migration backend-agnostic.
fn create_dev_type_text_expr(backend: DbBackend) -> SimpleExpr {
    let expr = Expr::col(NetIfaceConfigs::CreateDevType);
    match backend {
        DbBackend::Postgres => expr.cast_as(Alias::new("text")),
        DbBackend::MySql => expr.cast_as(Alias::new("char")),
        DbBackend::Sqlite => expr.into(),
    }
}

fn to_tagged_json(raw: &str) -> Value {
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        match parsed {
            Value::Object(ref map) if map.get("t").and_then(Value::as_str).is_some() => {
                return parsed;
            }
            Value::String(s) => return json!({ "t": s }),
            _ => {}
        }
    }
    json!({ "t": raw })
}

fn to_legacy_string(raw: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        match parsed {
            Value::Object(ref map) => {
                if let Some(tag) = map.get("t").and_then(Value::as_str) {
                    return tag.to_string();
                }
            }
            Value::String(s) => return s,
            _ => {}
        }
    }
    raw.to_string()
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let txn = db.begin().await?;
        let builder = manager.get_database_backend();

        let select = Query::select()
            .expr_as(create_dev_type_text_expr(builder), Alias::new("create_dev_type"))
            .columns([
                NetIfaceConfigs::Name,
                NetIfaceConfigs::UpdateAt,
                NetIfaceConfigs::ControllerName,
                NetIfaceConfigs::ZoneType,
                NetIfaceConfigs::EnableInBoot,
                NetIfaceConfigs::WifiMode,
                NetIfaceConfigs::XpsRps,
            ])
            .from(NetIfaceConfigs::Table)
            .to_owned();

        let rows: Vec<IfaceRow> =
            IfaceRow::find_by_statement(builder.build(&select)).all(&txn).await?;

        txn.execute(builder.build(&Table::drop().table(NetIfaceConfigs::Table).to_owned())).await?;

        txn.execute(
            builder.build(
                &Table::create()
                    .table(NetIfaceConfigs::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(NetIfaceConfigs::Name).string().primary_key())
                    .col(ColumnDef::new(NetIfaceConfigs::UpdateAt).double().default(0).not_null())
                    .col(
                        ColumnDef::new(NetIfaceConfigs::CreateDevType)
                            .json()
                            .not_null()
                            .default(json!({ "t": "no_need_to_create" })),
                    )
                    .col(ColumnDef::new(NetIfaceConfigs::ControllerName).string().null())
                    .col(
                        ColumnDef::new(NetIfaceConfigs::ZoneType)
                            .string()
                            .not_null()
                            .default("undefined"),
                    )
                    .col(
                        ColumnDef::new(NetIfaceConfigs::EnableInBoot)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(
                        ColumnDef::new(NetIfaceConfigs::WifiMode)
                            .string()
                            .not_null()
                            .default("undefined"),
                    )
                    .col(ColumnDef::new(NetIfaceConfigs::XpsRps).json().null())
                    .to_owned(),
            ),
        )
        .await?;

        if !rows.is_empty() {
            let mut insert = Query::insert()
                .into_table(NetIfaceConfigs::Table)
                .columns([
                    NetIfaceConfigs::Name,
                    NetIfaceConfigs::UpdateAt,
                    NetIfaceConfigs::CreateDevType,
                    NetIfaceConfigs::ControllerName,
                    NetIfaceConfigs::ZoneType,
                    NetIfaceConfigs::EnableInBoot,
                    NetIfaceConfigs::WifiMode,
                    NetIfaceConfigs::XpsRps,
                ])
                .to_owned();

            for row in rows {
                let create_dev_type = to_tagged_json(&row.create_dev_type);
                let xps_rps = row.xps_rps;
                insert.values_panic([
                    row.name.into(),
                    row.update_at.into(),
                    create_dev_type.into(),
                    row.controller_name.into(),
                    row.zone_type.into(),
                    row.enable_in_boot.into(),
                    row.wifi_mode.into(),
                    xps_rps.into(),
                ]);
            }

            txn.execute(builder.build(&insert)).await?;
        }

        txn.commit().await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let txn = db.begin().await?;
        let builder = manager.get_database_backend();

        let select = Query::select()
            .expr_as(create_dev_type_text_expr(builder), Alias::new("create_dev_type"))
            .columns([
                NetIfaceConfigs::Name,
                NetIfaceConfigs::UpdateAt,
                NetIfaceConfigs::ControllerName,
                NetIfaceConfigs::ZoneType,
                NetIfaceConfigs::EnableInBoot,
                NetIfaceConfigs::WifiMode,
                NetIfaceConfigs::XpsRps,
            ])
            .from(NetIfaceConfigs::Table)
            .to_owned();

        let rows: Vec<IfaceRow> =
            IfaceRow::find_by_statement(builder.build(&select)).all(&txn).await?;

        txn.execute(builder.build(&Table::drop().table(NetIfaceConfigs::Table).to_owned())).await?;

        txn.execute(
            builder.build(
                &Table::create()
                    .table(NetIfaceConfigs::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(NetIfaceConfigs::Name).string().primary_key())
                    .col(ColumnDef::new(NetIfaceConfigs::UpdateAt).double().default(0).not_null())
                    .col(
                        ColumnDef::new(NetIfaceConfigs::CreateDevType)
                            .string()
                            .not_null()
                            .default("no_need_to_create"),
                    )
                    .col(ColumnDef::new(NetIfaceConfigs::ControllerName).string().null())
                    .col(
                        ColumnDef::new(NetIfaceConfigs::ZoneType)
                            .string()
                            .not_null()
                            .default("undefined"),
                    )
                    .col(
                        ColumnDef::new(NetIfaceConfigs::EnableInBoot)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(
                        ColumnDef::new(NetIfaceConfigs::WifiMode)
                            .string()
                            .not_null()
                            .default("undefined"),
                    )
                    .col(ColumnDef::new(NetIfaceConfigs::XpsRps).json().null())
                    .to_owned(),
            ),
        )
        .await?;

        if !rows.is_empty() {
            let mut insert = Query::insert()
                .into_table(NetIfaceConfigs::Table)
                .columns([
                    NetIfaceConfigs::Name,
                    NetIfaceConfigs::UpdateAt,
                    NetIfaceConfigs::CreateDevType,
                    NetIfaceConfigs::ControllerName,
                    NetIfaceConfigs::ZoneType,
                    NetIfaceConfigs::EnableInBoot,
                    NetIfaceConfigs::WifiMode,
                    NetIfaceConfigs::XpsRps,
                ])
                .to_owned();

            for row in rows {
                let create_dev_type = to_legacy_string(&row.create_dev_type);
                let xps_rps = row.xps_rps;
                insert.values_panic([
                    row.name.into(),
                    row.update_at.into(),
                    create_dev_type.into(),
                    row.controller_name.into(),
                    row.zone_type.into(),
                    row.enable_in_boot.into(),
                    row.wifi_mode.into(),
                    xps_rps.into(),
                ]);
            }

            txn.execute(builder.build(&insert)).await?;
        }

        txn.commit().await?;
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
                CREATE TABLE net_iface_configs (
                    name TEXT PRIMARY KEY NOT NULL,
                    update_at REAL NOT NULL DEFAULT 0,
                    create_dev_type TEXT NOT NULL DEFAULT 'no_need_to_create',
                    controller_name TEXT NULL,
                    zone_type TEXT NOT NULL DEFAULT 'undefined',
                    enable_in_boot INTEGER NOT NULL DEFAULT 1,
                    wifi_mode TEXT NOT NULL DEFAULT 'undefined',
                    xps_rps TEXT NULL
                );
                INSERT INTO net_iface_configs
                    (name, update_at, create_dev_type, controller_name, zone_type, enable_in_boot, wifi_mode, xps_rps)
                VALUES
                    ('br_lan', 10.0, 'bridge', NULL, 'lan', 1, 'undefined', NULL),
                    ('eth0', 20.0, 'no_need_to_create', NULL, 'wan', 1, 'undefined', '{"xps":"f","rps":"ff"}'),
                    ('eth1', 30.0, 'no_need_to_create', 'br_lan', 'undefined', 0, 'ap', NULL);
                "#,
            )
            .await
            .unwrap();
        database
    }

    async fn raw_create_dev_type(
        db: &sea_orm_migration::sea_orm::DatabaseConnection,
        name: &str,
    ) -> String {
        let row = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT create_dev_type FROM net_iface_configs WHERE name = ?",
                [name.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        row.try_get("", "create_dev_type").unwrap()
    }

    #[test]
    fn create_dev_type_is_cast_to_text_for_non_sqlite_backends() {
        fn select_sql(backend: DbBackend) -> String {
            let select = Query::select()
                .expr_as(create_dev_type_text_expr(backend), Alias::new("create_dev_type"))
                .from(NetIfaceConfigs::Table)
                .to_owned();
            backend.build(&select).sql
        }

        let postgres = select_sql(DbBackend::Postgres);
        assert!(postgres.contains("CAST("), "{postgres}");
        assert!(postgres.contains("AS text"), "{postgres}");

        let mysql = select_sql(DbBackend::MySql);
        assert!(mysql.contains("CAST("), "{mysql}");
        assert!(mysql.contains("AS char"), "{mysql}");

        let sqlite = select_sql(DbBackend::Sqlite);
        assert!(!sqlite.contains("CAST("), "{sqlite}");
    }

    #[tokio::test]
    async fn converts_legacy_strings_to_tagged_json_and_preserves_columns() {
        let db = test_db().await;
        let manager = SchemaManager::new(&db);

        Migration.up(&manager).await.unwrap();

        let br: Value = serde_json::from_str(&raw_create_dev_type(&db, "br_lan").await).unwrap();
        assert_eq!(br, json!({ "t": "bridge" }));

        let eth0: Value = serde_json::from_str(&raw_create_dev_type(&db, "eth0").await).unwrap();
        assert_eq!(eth0, json!({ "t": "no_need_to_create" }));

        let row = db
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT controller_name, zone_type, enable_in_boot, wifi_mode, xps_rps FROM net_iface_configs WHERE name = 'eth0'".to_string(),
            ))
            .await
            .unwrap()
            .unwrap();
        let xps_rps: Option<Value> = row.try_get("", "xps_rps").unwrap();
        assert_eq!(xps_rps.unwrap(), json!({ "xps": "f", "rps": "ff" }));

        let eth1_row = db
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT controller_name, enable_in_boot, wifi_mode FROM net_iface_configs WHERE name = 'eth1'".to_string(),
            ))
            .await
            .unwrap()
            .unwrap();
        let controller: Option<String> = eth1_row.try_get("", "controller_name").unwrap();
        let enable_in_boot: bool = eth1_row.try_get("", "enable_in_boot").unwrap();
        let wifi_mode: String = eth1_row.try_get("", "wifi_mode").unwrap();
        assert_eq!(controller.as_deref(), Some("br_lan"));
        assert!(!enable_in_boot);
        assert_eq!(wifi_mode, "ap");
    }

    #[tokio::test]
    async fn up_is_idempotent_and_down_up_roundtrip_works() {
        let db = test_db().await;
        let manager = SchemaManager::new(&db);

        Migration.up(&manager).await.unwrap();
        Migration.up(&manager).await.unwrap();
        let br: Value = serde_json::from_str(&raw_create_dev_type(&db, "br_lan").await).unwrap();
        assert_eq!(br, json!({ "t": "bridge" }));

        Migration.down(&manager).await.unwrap();
        assert_eq!(raw_create_dev_type(&db, "br_lan").await, "bridge");
        assert_eq!(raw_create_dev_type(&db, "eth0").await, "no_need_to_create");

        Migration.up(&manager).await.unwrap();
        let br: Value = serde_json::from_str(&raw_create_dev_type(&db, "br_lan").await).unwrap();
        assert_eq!(br, json!({ "t": "bridge" }));
    }
}
