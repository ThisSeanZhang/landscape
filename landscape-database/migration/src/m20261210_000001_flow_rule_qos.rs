use sea_orm_migration::prelude::*;

use crate::tables::dns_rule::DNSRuleConfigs;
use crate::tables::dst_ip_rule::DstIpRuleConfigs;

/// Adds a nullable `qos` column (CAKE tin minor, `1..=4`) to the destination
/// IP rule and DNS rule tables. `NULL` means "unclassified" (no priority).
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_column("dst_ip_rule_configs", "qos").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(DstIpRuleConfigs::Table)
                        .add_column(ColumnDef::new(DstIpRuleConfigs::Qos).integer().null())
                        .to_owned(),
                )
                .await?;
        }

        if !manager.has_column("dns_rule_configs", "qos").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(DNSRuleConfigs::Table)
                        .add_column(ColumnDef::new(DNSRuleConfigs::Qos).integer().null())
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_column("dst_ip_rule_configs", "qos").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(DstIpRuleConfigs::Table)
                        .drop_column(DstIpRuleConfigs::Qos)
                        .to_owned(),
                )
                .await?;
        }

        if manager.has_column("dns_rule_configs", "qos").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table(DNSRuleConfigs::Table)
                        .drop_column(DNSRuleConfigs::Qos)
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}
