use std::fmt::Debug;

use crate::database::FlowId;

use super::error::DbError;

/// Values before and after a write operation; `old` is `None` for pure inserts.
/// Read within the same transaction as the write, so `old` is guaranteed to be
/// the row that was actually replaced (useful for rollback or event payloads).
#[derive(Debug, Clone)]
pub struct Change<D> {
    pub old: Option<D>,
    pub new: D,
}

impl<D> Change<D> {
    pub fn old(&self) -> Option<&D> {
        self.old.as_ref()
    }

    pub fn current(&self) -> &D {
        &self.new
    }
}

/// Which rows a validated write may affect. The check and write share a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    Insert,
    Update,
}

/// Unified storage interface: write operations return `Change`, batch writes
/// are all-or-nothing in a single transaction, and reads propagate `DbError`.
///
/// # Semantics
///
/// - `update_at` is the optimistic-lock version, managed through the shared
///   [`LandscapeDBStore`](super::repository::LandscapeDBStore) trait; every
///   entity must have an `update_at` field. Every write refreshes it to a value
///   strictly greater than the stored one, so clients holding a stale value
///   fail an update with `DbError::Conflict`. Inserts always require a new key.
#[async_trait::async_trait]
pub trait ConfigStore: Send + Sync {
    type Data: Send + Sync + Debug;
    type Id: Send + Sync + Debug;

    /// Lists all rows.
    async fn list(&self) -> Result<Vec<Self::Data>, DbError>;

    /// Reads a single row; `Ok(None)` if the id is missing.
    async fn find_by_id(&self, id: Self::Id) -> Result<Option<Self::Data>, DbError>;

    /// Validate and write with explicit intent, in one transaction.
    async fn write(
        &self,
        config: Self::Data,
        mode: WriteMode,
    ) -> Result<Change<Self::Data>, DbError>;

    async fn insert(&self, config: Self::Data) -> Result<Change<Self::Data>, DbError> {
        self.write(config, WriteMode::Insert).await
    }

    async fn update(&self, config: Self::Data) -> Result<Change<Self::Data>, DbError> {
        self.write(config, WriteMode::Update).await
    }

    async fn write_many(
        &self,
        configs: Vec<Self::Data>,
        mode: WriteMode,
    ) -> Result<Vec<Change<Self::Data>>, DbError>;

    async fn insert_many(
        &self,
        configs: Vec<Self::Data>,
    ) -> Result<Vec<Change<Self::Data>>, DbError> {
        self.write_many(configs, WriteMode::Insert).await
    }

    async fn update_many(
        &self,
        configs: Vec<Self::Data>,
    ) -> Result<Vec<Change<Self::Data>>, DbError> {
        self.write_many(configs, WriteMode::Update).await
    }

    /// Read and delete within a transaction, returning the deleted value.
    async fn delete_and_get(&self, id: Self::Id) -> Result<Option<Self::Data>, DbError>;

    /// Batch read by id with a single `IN` query; preserves input order and
    /// duplicates, silently skips missing ids.
    async fn find_ids(&self, ids: Vec<Self::Id>) -> Result<Vec<Self::Data>, DbError>;
}

/// Flow-scoped reads for configs that belong to a [`FlowId`].
#[async_trait::async_trait]
pub trait ConfigFlowStore: ConfigStore {
    async fn find_by_flow_id(&self, flow_id: FlowId) -> Result<Vec<Self::Data>, DbError>;
}

/// Trusted initialization and synchronization only. Skips domain and version
/// checks while retaining transactions, key constraints and server timestamps.
#[async_trait::async_trait]
pub trait InternalConfigStore: ConfigStore {
    async fn insert_unchecked(&self, config: Self::Data) -> Result<Change<Self::Data>, DbError>;
    async fn update_unchecked(&self, config: Self::Data) -> Result<Change<Self::Data>, DbError>;
    async fn upsert_unchecked(&self, config: Self::Data) -> Result<Change<Self::Data>, DbError>;
    async fn upsert_many_unchecked(
        &self,
        configs: Vec<Self::Data>,
    ) -> Result<Vec<Change<Self::Data>>, DbError>;
}
