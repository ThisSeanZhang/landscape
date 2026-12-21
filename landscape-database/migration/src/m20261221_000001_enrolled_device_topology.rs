use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, Statement},
};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(DeriveIden)]
enum DeviceTags {
    Table,
    Id,
    Name,
    NameKey,
    Color,
    UpdateAt,
}

// Keep the existing JSON column. Its elements are names before this migration and UUIDs after.
async fn convert_tags(manager: &SchemaManager<'_>, up: bool) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let backend = manager.get_database_backend();
    let mut names = HashMap::<String, String>::new();
    if !up {
        for row in
            db.query_all(Statement::from_string(backend, "SELECT id,name FROM device_tags")).await?
        {
            names.insert(row.try_get::<Uuid>("", "id")?.to_string(), row.try_get("", "name")?);
        }
    }
    let rows = db
        .query_all(Statement::from_string(
            backend,
            "SELECT id,tag,update_at FROM enrolled_devices ORDER BY update_at,id",
        ))
        .await?;
    for row in rows {
        let device_id: Uuid = row.try_get("", "id")?;
        let tags: serde_json::Value = row.try_get("", "tag")?;
        let tags: Vec<String> = serde_json::from_value(tags)
            .map_err(|e| DbErr::Custom(format!("Invalid tags on device {device_id}: {e}")))?;
        if tags.is_empty() {
            continue;
        }
        let mut converted = Vec::new();
        for value in tags {
            if !up {
                let name = names.get(&value).ok_or_else(|| {
                    DbErr::Custom(format!("Unknown tag {value} on device {device_id}"))
                })?;
                converted.push(name.clone());
                continue;
            }
            let name = value.trim();
            if name.is_empty() {
                continue;
            }
            let key = name.to_lowercase();
            if !names.contains_key(&key) {
                let id = Uuid::new_v4();
                let ts: f64 = row.try_get("", "update_at")?;
                let colors = [
                    "#2080f0", "#18a058", "#d97706", "#8b5cf6", "#0891b2", "#e05279", "#6366f1",
                    "#64748b",
                ];
                let color = colors[names.len() % colors.len()];
                let insert = Query::insert()
                    .into_table(DeviceTags::Table)
                    .columns([
                        DeviceTags::Id,
                        DeviceTags::Name,
                        DeviceTags::NameKey,
                        DeviceTags::Color,
                        DeviceTags::UpdateAt,
                    ])
                    .values_panic([
                        id.into(),
                        name.into(),
                        key.clone().into(),
                        color.into(),
                        ts.into(),
                    ])
                    .to_owned();
                db.execute(backend.build(&insert)).await?;
                names.insert(key.clone(), id.to_string());
            }
            if !converted.contains(&names[&key]) {
                converted.push(names[&key].clone());
            }
        }
        let update = Query::update()
            .table(EnrolledDevice::Table)
            .value(EnrolledDevice::Tag, serde_json::json!(converted))
            .and_where(Expr::col(EnrolledDevice::Id).eq(device_id))
            .to_owned();
        db.execute(backend.build(&update)).await?;
    }
    Ok(())
}

use crate::tables::enrolled_device::EnrolledDevice;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(EnrolledDevice::Table)
                    .add_column(
                        ColumnDef::new(EnrolledDevice::ShowInTopology)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(EnrolledDevice::Table)
                    .add_column(
                        ColumnDef::new(EnrolledDevice::Icon)
                            .json()
                            .not_null()
                            .default(serde_json::json!({"t":"preset","name":"generic"})),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(DeviceTags::Table)
                    .col(ColumnDef::new(DeviceTags::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(DeviceTags::Name).text().not_null())
                    .col(ColumnDef::new(DeviceTags::NameKey).text().not_null().unique_key())
                    .col(ColumnDef::new(DeviceTags::Color).string_len(7).not_null())
                    .col(ColumnDef::new(DeviceTags::UpdateAt).double().not_null())
                    .to_owned(),
            )
            .await?;
        convert_tags(manager, true).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        convert_tags(manager, false).await?;
        manager.drop_table(Table::drop().table(DeviceTags::Table).to_owned()).await?;
        manager
            .alter_table(
                Table::alter()
                    .table(EnrolledDevice::Table)
                    .drop_column(EnrolledDevice::Icon)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(EnrolledDevice::Table)
                    .drop_column(EnrolledDevice::ShowInTopology)
                    .to_owned(),
            )
            .await
    }
}
