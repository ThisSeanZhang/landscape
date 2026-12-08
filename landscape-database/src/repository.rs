use std::fmt::Debug;

use landscape_common::database::FlowId;
use landscape_common::database::error::DbError;
use landscape_common::database::repository::LandscapeDBStore;
use sea_orm::{
    ActiveModelBehavior, ActiveModelTrait, DatabaseConnection, EntityTrait, FromQueryResult,
    IntoActiveModel, PrimaryKeyTrait,
};
use serde::de::DeserializeOwned;

/// Maps domain data onto a Sea-ORM ActiveModel.
pub trait UpdateActiveModel<ActiveModel> {
    fn update(self, active: &mut ActiveModel);
}

/// Fallible decoding from a Sea-ORM `Model` into a domain config `Data`.
///
/// Replaces infallible `From<Model>` so corrupted JSON columns surface as
/// typed `DbError` instead of panicking inside `unwrap()`.
pub trait TryFromModel<Model>: Sized {
    fn try_from_model(model: Model) -> Result<Self, DbError>;
}

/// Decodes a persisted JSON column into `T`, returning `DbError::Database`
/// instead of panicking on malformed data.
pub(crate) fn decode_json<T: DeserializeOwned>(
    value: serde_json::Value,
    field: &'static str,
) -> Result<T, DbError> {
    serde_json::from_value(value)
        .map_err(|e| DbError::database_msg(format!("failed to decode column '{field}': {e}")))
}

/// Decodes a persisted JSON-serialized enum string into `T`.
pub(crate) fn decode_json_str<T: DeserializeOwned>(
    value: String,
    field: &'static str,
) -> Result<T, DbError> {
    decode_json(serde_json::Value::String(value), field)
}

/// Sea-ORM-specific Repository trait (implementation detail).
pub trait Repository
where
    Self: Sync + Send,
{
    type Model: Send + FromQueryResult + IntoActiveModel<Self::ActiveModel>;
    type Entity: EntityTrait<Model = Self::Model, ActiveModel = Self::ActiveModel>;
    type ActiveModel: ActiveModelTrait<Entity = Self::Entity> + Send + ActiveModelBehavior;
    type Data: Send
        + Sync
        + Into<Self::ActiveModel>
        + TryFromModel<Self::Model>
        + UpdateActiveModel<Self::ActiveModel>
        + LandscapeDBStore<Self::Id>
        + Debug;
    type Id: Into<<<Self::Entity as EntityTrait>::PrimaryKey as PrimaryKeyTrait>::ValueType>
        + Send
        + Sync
        + Debug;

    /// Provides the database connection.
    fn db(&self) -> &DatabaseConnection;
}

/// Flow filter expression (Sea-ORM specific).
pub trait FlowFilterExpr {
    fn get_flow_filter(id: FlowId) -> sea_orm::sea_query::SimpleExpr;
}
