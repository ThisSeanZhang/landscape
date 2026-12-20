use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Alias::new("lan_pending_detaches"))
                    .col(ColumnDef::new(Alias::new("bridge")).string_len(15).not_null())
                    .col(ColumnDef::new(Alias::new("port")).string_len(15).not_null())
                    // The network may already be gone when the detach runs.
                    .col(ColumnDef::new(Alias::new("lan_network_id")).uuid().not_null())
                    .primary_key(Index::create().col(Alias::new("bridge")).col(Alias::new("port")))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(Alias::new("lan_pending_detaches")).to_owned()).await
    }
}
