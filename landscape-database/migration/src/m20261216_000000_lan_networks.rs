//! Add LAN identities without removing the legacy topology or service keys.
//! The migration runner commits the schema, memberships and references together.
use sea_orm_migration::{prelude::*, sea_orm::DbBackend};

use crate::tables::lan_network::{LanNetworkMembers as Member, LanNetworks as Network};

mod backfill;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

#[derive(DeriveMigrationName)]
pub struct Migration;

// Each service has at most one config per network. Devices are many-to-one.
// References are managed by the application within a write transaction.
const SERVICES: [&str; 3] =
    ["dhcp_v4_server_configs", "lan_ipv6_service_configs_v2", "route_lan_service_configs"];
const DEVICES: &str = "enrolled_devices";

fn bindings() -> impl Iterator<Item = &'static str> {
    SERVICES.into_iter().chain([DEVICES])
}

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
                    .col(
                        ColumnDef::new(Network::Vid)
                            .small_unsigned()
                            .not_null()
                            .check(Expr::col(Network::Vid).between(1, 4094)),
                    )
                    .col(
                        ColumnDef::new(Network::Pcp)
                            .tiny_unsigned()
                            .not_null()
                            .default(0)
                            .check(Expr::col(Network::Pcp).between(0, 7)),
                    )
                    .col(ColumnDef::new(Network::Mac).string().null())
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

        for table in bindings() {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .add_column(ColumnDef::new(Member::LanNetworkId).uuid().null())
                        .to_owned(),
                )
                .await?;
            let mut index = Index::create();
            index
                .table(Alias::new(table))
                .name(format!("idx_{table}_lan_network_id"))
                .col(Member::LanNetworkId);
            if table != DEVICES {
                index.unique();
            }
            manager.create_index(index).await?;
        }
        backfill::write(manager, networks).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in bindings() {
            manager
                .drop_index(
                    Index::drop()
                        .table(Alias::new(table))
                        .name(format!("idx_{table}_lan_network_id"))
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .drop_column(Member::LanNetworkId)
                        .to_owned(),
                )
                .await?;
        }
        manager.drop_table(Table::drop().table(Member::Table).to_owned()).await?;
        manager.drop_table(Table::drop().table(Network::Table).to_owned()).await
    }
}
