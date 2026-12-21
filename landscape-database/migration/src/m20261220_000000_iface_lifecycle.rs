use crate::tables::{container::ContainerNetworks, iface::NetIfaceConfigs as Iface};
use sea_orm_migration::{prelude::*, sea_orm::ConnectionTrait};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let backend = db.get_database_backend();
        manager
            .alter_table(
                Table::alter()
                    .table(Iface::Table)
                    .add_column(
                        ColumnDef::new(Iface::Lifecycle).string().not_null().default("external"),
                    )
                    .to_owned(),
            )
            .await?;
        let owned = Query::select()
            .column(ContainerNetworks::BridgeName)
            .from(ContainerNetworks::Table)
            .to_owned();
        let containers = db
            .query_all(backend.build(&owned))
            .await?
            .into_iter()
            .map(|row| row.try_get_by_index::<String>(0))
            .collect::<Result<std::collections::HashSet<_>, _>>()?;
        let query = Query::select()
            .columns([Iface::Name, Iface::CreateDevType])
            .from(Iface::Table)
            .to_owned();
        for row in db.query_all(backend.build(&query)).await? {
            let name: String = row.try_get("", "name")?;
            let kind: serde_json::Value = row.try_get("", "create_dev_type")?;
            if !matches!(kind["t"].as_str(), Some("bridge" | "vlan"))
                || name == "docker0"
                || name.starts_with("br-ld")
                || containers.contains(&name)
            {
                continue;
            }
            let update = Query::update()
                .table(Iface::Table)
                .value(Iface::Lifecycle, "landscape")
                .and_where(Expr::col(Iface::Name).eq(name))
                .to_owned();
            db.execute(backend.build(&update)).await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Older releases recreate every configured bridge at boot. Leave
        // docker0 to Docker even when rolling back past the lifecycle column.
        let db = manager.get_connection();
        let update = Query::update()
            .table(Iface::Table)
            .value(Iface::CreateDevType, serde_json::json!({"t":"no_need_to_create"}))
            .and_where(Expr::col(Iface::Name).eq("docker0"))
            .and_where(Expr::col(Iface::Lifecycle).eq("external"))
            .to_owned();
        db.execute(db.get_database_backend().build(&update)).await?;
        manager
            .alter_table(
                Table::alter().table(Iface::Table).drop_column(Iface::Lifecycle).to_owned(),
            )
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn preserves_virtual_devices_but_leaves_docker_external() -> Result<(), DbErr> {
        let db = sea_orm_migration::sea_orm::Database::connect("sqlite::memory:").await?;
        db.execute_unprepared(r#"CREATE TABLE container_networks(bridge_name TEXT);
        INSERT INTO container_networks VALUES ('custom');
        CREATE TABLE net_iface_configs(name TEXT PRIMARY KEY, create_dev_type TEXT);
        INSERT INTO net_iface_configs VALUES ('eth0','{"t":"no_need_to_create"}'),('br-office','{"t":"bridge"}'),
        ('custom','{"t":"bridge"}'),('br-ld0','{"t":"bridge"}'),('docker0','{"t":"bridge"}'),('br-0123456789ab','{"t":"bridge"}'),('trunk.2','{"t":"vlan"}');"#).await?;
        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await?;
        let query =
            Query::select().columns([Iface::Name, Iface::Lifecycle]).from(Iface::Table).to_owned();
        let rows = db.query_all(db.get_database_backend().build(&query)).await?;
        assert_eq!(rows.len(), 7);
        for row in rows {
            let name: String = row.try_get("", "name")?;
            let lifecycle: String = row.try_get("", "lifecycle")?;
            assert_eq!(
                lifecycle,
                if matches!(name.as_str(), "br-office" | "trunk.2" | "br-0123456789ab") {
                    "landscape"
                } else {
                    "external"
                }
            );
        }
        Migration.down(&manager).await?;
        assert!(!manager.has_column("net_iface_configs", "lifecycle").await?);
        Ok(())
    }
}
