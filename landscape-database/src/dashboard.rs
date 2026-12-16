use crate::provider::LandscapeDBServiceProvider;
use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
use landscape_common::system::ui::dashboard::{DashboardLayout, DashboardProfile};
use landscape_common::utils::time::now_ms;
use sea_orm::{Set, entity::prelude::*, sea_query::OnConflict};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "dashboard_layout")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub profile: String,
    pub version: i32,
    pub widgets: Json,
    pub updated_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl LandscapeDBServiceProvider {
    pub async fn dashboard_layout(
        &self,
        profile: DashboardProfile,
    ) -> Result<Option<DashboardLayout>, DbError> {
        let Some(row) = Entity::find_by_id(profile.key())
            .one(&self.database)
            .await
            .map_err(DbError::database)?
        else {
            return Ok(None);
        };
        Ok(Some(DashboardLayout {
            version: row.version,
            widgets: serde_json::from_value(row.widgets).map_err(DbError::database)?,
            updated_at: row.updated_at,
        }))
    }

    pub async fn save_dashboard_layout(
        &self,
        profile: DashboardProfile,
        mut layout: DashboardLayout,
    ) -> Result<DashboardLayout, DbError> {
        layout.validate(profile).map_err(ServiceConfigError::from)?;
        let expected = layout.updated_at;
        layout.updated_at = (now_ms() as i64).max(expected.saturating_add(1));
        let values = ActiveModel {
            version: Set(layout.version),
            widgets: Set(serde_json::to_value(&layout.widgets).map_err(DbError::database)?),
            updated_at: Set(layout.updated_at),
            ..Default::default()
        };
        // A stale update must not recreate a layout another browser just reset.
        let affected = if expected == 0 {
            Entity::insert(ActiveModel { profile: Set(profile.key().into()), ..values })
                .on_conflict(OnConflict::column(Column::Profile).do_nothing().to_owned())
                .exec_without_returning(&self.database)
                .await
                .map_err(DbError::database)?
        } else {
            Entity::update_many()
                .set(values)
                .filter(Column::Profile.eq(profile.key()))
                .filter(Column::UpdatedAt.eq(expected))
                .exec(&self.database)
                .await
                .map_err(DbError::database)?
                .rows_affected
        };
        if affected == 0 {
            return Err(DbError::Conflict);
        }
        Ok(layout)
    }

    pub async fn reset_dashboard_layout(
        &self,
        profile: DashboardProfile,
        updated_at: i64,
    ) -> Result<(), DbError> {
        let result = Entity::delete_many()
            .filter(Column::Profile.eq(profile.key()))
            .filter(Column::UpdatedAt.eq(updated_at))
            .exec(&self.database)
            .await
            .map_err(DbError::database)?;
        if result.rows_affected == 0 {
            return Err(DbError::Conflict);
        }
        Ok(())
    }
}
