use sea_orm_migration::prelude::*;

use crate::tables::container::Containers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Containers::Table)
                    .add_column(ColumnDef::new(Containers::DisplayName).string().null())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Containers::Table)
                    .drop_column(Containers::DisplayName)
                    .to_owned(),
            )
            .await
    }
}
