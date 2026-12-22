use crate::tables::wan_link::WanLinks;
use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum PortalProfiles {
    Table,
    Id,
    Name,
    Remark,
    Config,
    UpdateAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        use PortalProfiles::{Config, Id, Name, Remark, UpdateAt};
        manager
            .create_table(
                Table::create()
                    .table(PortalProfiles::Table)
                    .col(uuid(Id).primary_key())
                    .col(string(Name).unique_key())
                    .col(text_null(Remark))
                    .col(json(Config))
                    .col(double(UpdateAt))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(WanLinks::Table)
                    .add_column(json(WanLinks::Portal).default(serde_json::json!({})))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter().table(WanLinks::Table).drop_column(WanLinks::Portal).to_owned(),
            )
            .await?;
        manager.drop_table(Table::drop().table(PortalProfiles::Table).to_owned()).await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::{
        Migrator,
        runner::{down_transactional, up_transactional},
    };
    use sea_orm_migration::sea_orm::Database;

    #[tokio::test]
    async fn wan_link_portal_is_one_reversible_migration() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let mgr = SchemaManager::new(&db);
        let steps =
            Migrator::migrations().iter().position(|m| m.name() == Migration.name()).unwrap()
                as u32;
        up_transactional::<Migrator, _>(&db, Some(steps)).await.unwrap();
        for _ in 0..2 {
            assert!(!mgr.has_table("portal_profiles").await.unwrap());
            assert!(!mgr.has_column("wan_links", "portal").await.unwrap());
            up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
            assert!(mgr.has_table("portal_profiles").await.unwrap());
            assert!(mgr.has_column("portal_profiles", "config").await.unwrap());
            assert!(mgr.has_column("wan_links", "portal").await.unwrap());
            down_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
        }
    }
}
