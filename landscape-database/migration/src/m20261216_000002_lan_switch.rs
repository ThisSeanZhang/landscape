//! The new LAN configuration already exists. Keep the former master and port
//! names locally until the first successful startup, including across retries.
use sea_orm_migration::{prelude::*, sea_orm::ConnectionTrait};

use crate::tables::iface::NetIfaceConfigs as Iface;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum LanSwitchHandover {
    Table,
    IfaceName,
    BridgePorts,
}
use LanSwitchHandover as Handover;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let backend = db.get_database_backend();
        manager
            .rename_table(
                Table::rename()
                    .table(Alias::new("lan_network_legacy_names"), Handover::Table)
                    .to_owned(),
            )
            .await?;
        // NULL is a standalone interface. An empty list is a bridge without ports.
        manager
            .alter_table(
                Table::alter()
                    .table(Handover::Table)
                    .add_column(ColumnDef::new(Handover::BridgePorts).json().null())
                    .to_owned(),
            )
            .await?;
        let roots = Query::select()
            .columns([Iface::Name, Iface::CreateDevType])
            .from(Iface::Table)
            .and_where(Expr::col(Iface::Name).in_subquery(
                Query::select().column(Handover::IfaceName).from(Handover::Table).to_owned(),
            ))
            .to_owned();
        for row in db.query_all(backend.build(&roots)).await? {
            let kind: serde_json::Value = row.try_get_by_index(1)?;
            if kind["t"] != "bridge" {
                continue;
            }
            let name: String = row.try_get_by_index(0)?;
            let members = Query::select()
                .column(Iface::Name)
                .from(Iface::Table)
                .and_where(Expr::col(Iface::ControllerName).eq(&name))
                .to_owned();
            let ports = db
                .query_all(backend.build(&members))
                .await?
                .into_iter()
                .map(|port| port.try_get_by_index::<String>(0))
                .collect::<Result<Vec<_>, _>>()?;
            let remember = Query::update()
                .table(Handover::Table)
                .value(Handover::BridgePorts, serde_json::json!(ports))
                .and_where(Expr::col(Handover::IfaceName).eq(&name))
                .to_owned();
            db.execute(backend.build(&remember)).await?;
            let release = Query::update()
                .table(Iface::Table)
                .value(Iface::ControllerName, Option::<String>::None)
                .value(Iface::ZoneType, "lan")
                .and_where(Expr::col(Iface::ControllerName).eq(&name))
                .to_owned();
            db.execute(backend.build(&release)).await?;
            let delete = Query::delete()
                .from_table(Iface::Table)
                .and_where(Expr::col(Iface::Name).eq(name))
                .to_owned();
            db.execute(backend.build(&delete)).await?;
        }
        manager
            .drop_table(Table::drop().table(Alias::new("lan_legacy_device_names")).to_owned())
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Consumed mappings stay absent. The preceding downgrade resolves
        // networks without a former name to ld_sw.<vid>.
        manager
            .alter_table(
                Table::alter().table(Handover::Table).drop_column(Handover::BridgePorts).to_owned(),
            )
            .await?;
        manager
            .rename_table(
                Table::rename()
                    .table(Handover::Table, Alias::new("lan_network_legacy_names"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(Alias::new("lan_legacy_device_names"))
                    .col(ColumnDef::new(Alias::new("id")).uuid().not_null())
                    .col(ColumnDef::new(Alias::new("iface_name")).string().not_null())
                    .to_owned(),
            )
            .await
    }
}
