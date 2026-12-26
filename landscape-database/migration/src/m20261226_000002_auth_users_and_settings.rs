use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
    Username,
    Nickname,
    PasswordHash,
    IsSuperAdmin,
    IsDisabled,
    MustChangePassword,
    TokenVersion,
    Remark,
    CreatedAt,
    UpdateAt,
}

#[derive(DeriveIden)]
enum SystemSettings {
    Table,
    Key,
    Value,
    Version,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum AuthSigningKeys {
    Table,
    Id,
    Purpose,
    Secret,
    IsActive,
    CreatedAt,
    RevokedAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Users::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(Users::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(Users::Username).string_len(64).not_null())
                    .col(ColumnDef::new(Users::Nickname).string_len(64).not_null().default(""))
                    .col(ColumnDef::new(Users::PasswordHash).text().not_null())
                    .col(ColumnDef::new(Users::IsSuperAdmin).boolean().not_null().default(false))
                    .col(ColumnDef::new(Users::IsDisabled).boolean().not_null().default(false))
                    .col(
                        ColumnDef::new(Users::MustChangePassword)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .col(ColumnDef::new(Users::TokenVersion).big_integer().not_null().default(1))
                    .col(ColumnDef::new(Users::Remark).string().not_null().default(""))
                    .col(ColumnDef::new(Users::CreatedAt).double().not_null().default(0.0))
                    .col(ColumnDef::new(Users::UpdateAt).double().not_null().default(0.0))
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-users-username")
                    .table(Users::Table)
                    .col(Users::Username)
                    .unique()
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(SystemSettings::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(SystemSettings::Key)
                            .string_len(128)
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(SystemSettings::Value).json().not_null())
                    .col(ColumnDef::new(SystemSettings::Version).integer().not_null().default(1))
                    .col(ColumnDef::new(SystemSettings::UpdatedAt).big_integer().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(AuthSigningKeys::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(AuthSigningKeys::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(AuthSigningKeys::Purpose).string_len(32).not_null())
                    .col(ColumnDef::new(AuthSigningKeys::Secret).string().not_null())
                    .col(
                        ColumnDef::new(AuthSigningKeys::IsActive)
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .col(ColumnDef::new(AuthSigningKeys::CreatedAt).big_integer().not_null())
                    .col(ColumnDef::new(AuthSigningKeys::RevokedAt).big_integer().null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx-auth-signing-keys-purpose-active")
                    .table(AuthSigningKeys::Table)
                    .col(AuthSigningKeys::Purpose)
                    .col(AuthSigningKeys::IsActive)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(AuthSigningKeys::Table).to_owned()).await?;
        manager.drop_table(Table::drop().table(SystemSettings::Table).to_owned()).await?;
        manager.drop_table(Table::drop().table(Users::Table).to_owned()).await?;
        Ok(())
    }
}
