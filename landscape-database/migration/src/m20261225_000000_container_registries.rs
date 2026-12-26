use sea_orm_migration::prelude::*;

use crate::tables::container::ContainerRegistries;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(ContainerRegistries::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(ContainerRegistries::Id).uuid().primary_key())
                    .col(ColumnDef::new(ContainerRegistries::Name).string().not_null())
                    .col(
                        ColumnDef::new(ContainerRegistries::Kind)
                            .string()
                            .not_null()
                            .default("mirror"),
                    )
                    .col(ColumnDef::new(ContainerRegistries::Endpoint).string().not_null())
                    .col(ColumnDef::new(ContainerRegistries::UpstreamHost).string().null())
                    .col(
                        ColumnDef::new(ContainerRegistries::Enable)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(
                        ColumnDef::new(ContainerRegistries::Priority)
                            .integer()
                            .not_null()
                            .default(100),
                    )
                    .col(
                        ColumnDef::new(ContainerRegistries::AcceptInvalidCerts)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .col(ColumnDef::new(ContainerRegistries::Route).json().not_null())
                    .col(ColumnDef::new(ContainerRegistries::AuthUsername).string().null())
                    .col(ColumnDef::new(ContainerRegistries::AuthPassword).string().null())
                    .col(
                        ColumnDef::new(ContainerRegistries::Remark).string().not_null().default(""),
                    )
                    .col(
                        ColumnDef::new(ContainerRegistries::UpdateAt)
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
                    .name("idx-container-registries-name")
                    .table(ContainerRegistries::Table)
                    .col(ContainerRegistries::Name)
                    .unique()
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(ContainerRegistries::Table).to_owned()).await
    }
}
