use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum DashboardLayout {
    Table,
    Profile,
    Version,
    Widgets,
    UpdatedAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use DashboardLayout::{Profile, UpdatedAt, Version, Widgets};
        manager
            .create_table(
                Table::create()
                    .table(DashboardLayout::Table)
                    .col(ColumnDef::new(Profile).string_len(32).not_null().primary_key())
                    .col(ColumnDef::new(Version).integer().not_null())
                    .col(ColumnDef::new(Widgets).json().not_null())
                    .col(ColumnDef::new(UpdatedAt).big_integer().not_null())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(DashboardLayout::Table).to_owned()).await
    }
}
