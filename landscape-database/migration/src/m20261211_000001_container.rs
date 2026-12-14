use sea_orm_migration::prelude::*;

use crate::tables::container::{ContainerNetworks, Containers};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Containers::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(Containers::Id).uuid().primary_key())
                    .col(ColumnDef::new(Containers::Enable).boolean().not_null().default(true))
                    .col(ColumnDef::new(Containers::Name).string().not_null())
                    .col(ColumnDef::new(Containers::Config).json().not_null())
                    .col(
                        ColumnDef::new(Containers::NetworkMode).string().not_null().default("none"),
                    )
                    .col(ColumnDef::new(Containers::NetworkId).uuid().null())
                    .col(ColumnDef::new(Containers::Ipv4).string().null())
                    .col(ColumnDef::new(Containers::HostIpv4).string().null())
                    .col(ColumnDef::new(Containers::Mac).string().null())
                    .col(ColumnDef::new(Containers::Remark).string().not_null().default(""))
                    .col(ColumnDef::new(Containers::UpdateAt).double().not_null().default(0.0))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk-containers-network-id")
                            .from(Containers::Table, Containers::NetworkId)
                            .to(ContainerNetworks::Table, ContainerNetworks::Id)
                            .on_delete(ForeignKeyAction::Restrict)
                            .on_update(ForeignKeyAction::Restrict),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-containers-name")
                    .table(Containers::Table)
                    .col(Containers::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-containers-network-id")
                    .table(Containers::Table)
                    .col(Containers::NetworkId)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(Containers::Table).to_owned()).await
    }
}
