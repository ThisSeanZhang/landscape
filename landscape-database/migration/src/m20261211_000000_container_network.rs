use sea_orm_migration::prelude::*;

use crate::tables::container::ContainerNetworks;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(ContainerNetworks::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(ContainerNetworks::Id).uuid().primary_key())
                    .col(ColumnDef::new(ContainerNetworks::Name).string().not_null())
                    .col(
                        ColumnDef::new(ContainerNetworks::Enable)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(ColumnDef::new(ContainerNetworks::BridgeName).string().not_null())
                    .col(ColumnDef::new(ContainerNetworks::Gateway).string().not_null())
                    .col(ColumnDef::new(ContainerNetworks::Prefix).tiny_unsigned().not_null())
                    .col(ColumnDef::new(ContainerNetworks::Remark).string().not_null().default(""))
                    .col(
                        ColumnDef::new(ContainerNetworks::UpdateAt)
                            .double()
                            .not_null()
                            .default(0.0),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-container-networks-name")
                    .table(ContainerNetworks::Table)
                    .col(ContainerNetworks::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-container-networks-bridge-name")
                    .table(ContainerNetworks::Table)
                    .col(ContainerNetworks::BridgeName)
                    .unique()
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(ContainerNetworks::Table).to_owned()).await
    }
}
