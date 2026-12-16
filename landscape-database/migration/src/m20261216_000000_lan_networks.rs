//! Move ownership of existing LAN bridges to LAN networks without modifying kernel links.
use sea_orm_migration::{prelude::*, sea_orm::DbBackend};

use crate::tables::lan_network::{LanNetworkMembers as Member, LanNetworks as Network};

mod backfill;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let networks = backfill::plan(manager).await?;
        manager
            .create_table(
                Table::create()
                    .table(Network::Table)
                    .col(ColumnDef::new(Network::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(Network::Name).string().not_null().default(""))
                    .col(ColumnDef::new(Network::Mode).string_len(16).not_null())
                    .col(ColumnDef::new(Network::IfaceName).string().null().unique_key())
                    .col(ColumnDef::new(Network::CreateBridge).boolean().not_null().default(false))
                    .col(ColumnDef::new(Network::EnableRouting).boolean().not_null().default(false))
                    .col(
                        ColumnDef::new(Network::Vid)
                            .small_unsigned()
                            .null()
                            .check(Expr::col(Network::Vid).between(1, 4094)),
                    )
                    .col(
                        ColumnDef::new(Network::Pcp)
                            .tiny_unsigned()
                            .null()
                            .check(Expr::col(Network::Pcp).between(0, 7)),
                    )
                    .col(ColumnDef::new(Network::Mac).string().null())
                    .check(
                        Expr::col(Network::Mode)
                            .eq("interface")
                            .and(Expr::col(Network::IfaceName).is_not_null())
                            .and(Expr::col(Network::IfaceName).ne(""))
                            .and(Expr::col(Network::Vid).is_null())
                            .and(Expr::col(Network::Pcp).is_null())
                            .and(
                                Expr::col(Network::CreateBridge)
                                    .eq(true)
                                    .or(Expr::col(Network::Mac).is_null()),
                            )
                            .or(Expr::col(Network::Mode)
                                .eq("vlan_filtering")
                                .and(Expr::col(Network::IfaceName).is_null())
                                .and(Expr::col(Network::CreateBridge).eq(false))
                                .and(Expr::col(Network::Vid).is_not_null())
                                .and(Expr::col(Network::Pcp).is_not_null())),
                    )
                    .col(ColumnDef::new(Network::UpdateAt).double().not_null())
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .table(Network::Table)
                    .name("idx_lan_networks_vid")
                    .col(Network::Vid)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(Member::Table)
                    .col(ColumnDef::new(Member::LanNetworkId).uuid().not_null())
                    .col(ColumnDef::new(Member::IfaceName).string().not_null())
                    .col(ColumnDef::new(Member::Tagged).boolean().not_null().default(false))
                    .col(ColumnDef::new(Member::UpdateAt).double().not_null())
                    .primary_key(Index::create().col(Member::LanNetworkId).col(Member::IfaceName))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .table(Member::Table)
                    .name("idx_lan_members_iface")
                    .col(Member::IfaceName)
                    .to_owned(),
            )
            .await?;
        // MySQL has no partial indexes. SQLite and PostgreSQL can also
        // enforce the one-PVID-per-port invariant on concurrent writes.
        if manager.get_database_backend() != DbBackend::MySql {
            manager
                .create_index(
                    Index::create()
                        .table(Member::Table)
                        .name("idx_lan_members_untagged")
                        .col(Member::IfaceName)
                        .unique()
                        .and_where(Expr::col(Member::Tagged).eq(false))
                        .to_owned(),
                )
                .await?;
        }

        backfill::write(manager, networks).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        backfill::restore(manager).await?;
        manager.drop_table(Table::drop().table(Member::Table).to_owned()).await?;
        manager.drop_table(Table::drop().table(Network::Table).to_owned()).await
    }
}
