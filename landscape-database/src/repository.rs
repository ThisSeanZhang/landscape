use std::fmt::Debug;

use landscape_common::database::FlowId;
use landscape_common::database::repository::LandscapeDBStore;
use sea_orm::{
    ActiveModelBehavior, ActiveModelTrait, DatabaseConnection, EntityTrait, FromQueryResult,
    IntoActiveModel, PrimaryKeyTrait,
};

/// Maps domain data onto a Sea-ORM ActiveModel.
pub trait UpdateActiveModel<ActiveModel> {
    fn update(self, active: &mut ActiveModel);
}

/// Sea-ORM-specific Repository trait (implementation detail).
pub trait Repository
where
    Self: Sync + Send,
{
    type Model: Send + Into<Self::Data> + FromQueryResult + IntoActiveModel<Self::ActiveModel>;
    type Entity: EntityTrait<Model = Self::Model, ActiveModel = Self::ActiveModel>;
    type ActiveModel: ActiveModelTrait<Entity = Self::Entity> + Send + ActiveModelBehavior;
    type Data: Send
        + Sync
        + Into<Self::ActiveModel>
        + From<Self::Model>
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
