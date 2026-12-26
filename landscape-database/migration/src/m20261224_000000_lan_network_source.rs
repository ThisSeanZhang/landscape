use sea_orm_migration::{prelude::*, schema::*};

use crate::tables::lan_network::LanNetworks;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(LanNetworks::Table)
                    .add_column(string(LanNetworks::Source).not_null().default("manual"))
                    .to_owned(),
            )
            .await?;

        manager
            .get_connection()
            .execute_unprepared(
                r#"
                UPDATE lan_networks
                SET source = 'container'
                WHERE mode = 'interface'
                  AND create_bridge = 0
                  AND iface_name IN (SELECT bridge_name FROM container_networks)
                "#,
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(LanNetworks::Table)
                    .drop_column(LanNetworks::Source)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }
}
