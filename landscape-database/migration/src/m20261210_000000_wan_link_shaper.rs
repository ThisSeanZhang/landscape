use sea_orm_migration::prelude::*;

use crate::tables::wan_link::WanLinks;
use crate::tables::wan_link_shaper::WanLinkShapers;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(WanLinkShapers::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(WanLinkShapers::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(WanLinkShapers::LinkId).uuid().not_null())
                    .col(ColumnDef::new(WanLinkShapers::Name).string().not_null().default(""))
                    .col(ColumnDef::new(WanLinkShapers::Remark).string().not_null().default(""))
                    .col(ColumnDef::new(WanLinkShapers::Enable).boolean().not_null().default(false))
                    .col(
                        ColumnDef::new(WanLinkShapers::EgressKbps).unsigned().not_null().default(0),
                    )
                    .col(ColumnDef::new(WanLinkShapers::Overhead).integer())
                    .col(ColumnDef::new(WanLinkShapers::Mpu).unsigned())
                    .col(ColumnDef::new(WanLinkShapers::Diffserv).json().not_null())
                    .col(
                        ColumnDef::new(WanLinkShapers::AckFilter)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .col(ColumnDef::new(WanLinkShapers::Wash).boolean().not_null().default(false))
                    .col(ColumnDef::new(WanLinkShapers::UpdateAt).double().not_null().default(0.0))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk-wan-link-shaper-link")
                            .from(WanLinkShapers::Table, WanLinkShapers::LinkId)
                            .to(WanLinks::Table, WanLinks::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-wan-link-shaper-link-id")
                    .table(WanLinkShapers::Table)
                    .col(WanLinkShapers::LinkId)
                    .unique()
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(WanLinkShapers::Table).to_owned()).await
    }
}
