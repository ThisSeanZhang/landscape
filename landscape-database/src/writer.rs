use std::collections::HashMap;
use std::fmt::Debug;
use std::marker::PhantomData;

use landscape_common::database::error::DbError;
use landscape_common::database::repository::LandscapeDBStore;
use landscape_common::database::store::{Change, WriteMode};
use landscape_common::database::validator::ValidatableConfig;
use sea_orm::error::RuntimeErr;
use sea_orm::sea_query::{Expr, IntoValueTuple};
use sea_orm::{
    ActiveModelBehavior, ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction,
    DbErr, EntityTrait, FromQueryResult, IdenStatic, IntoActiveModel, Iterable, PrimaryKeyToColumn,
    QueryFilter,
};

use crate::repository::{TryFromModel, UpdateActiveModel};
use crate::validator::RepoValidator;

#[derive(Clone, Copy)]
pub(crate) enum InternalWriteMode {
    Insert,
    Update,
    Upsert,
}

type IdTypeOf<E> = <<E as EntityTrait>::PrimaryKey as sea_orm::PrimaryKeyTrait>::ValueType;

/// Runs `$body(txn)` inside a transaction, retrying retryable SQLite write races
/// (see [`is_retryable_code`]) with bounded exponential backoff. Retries cover
/// every statement in the transaction and the COMMIT itself, because WAL
/// read-to-write upgrades can hit SQLITE_BUSY / SQLITE_BUSY_SNAPSHOT at any
/// point — and SQLite deliberately skips the busy handler for upgrades from an
/// open read transaction (deadlock avoidance), so this loop is the only wait
/// mechanism they get. A failed attempt is rolled back and re-run in a fresh
/// transaction (re-reading the latest snapshot).
///
/// A macro because the body borrows the transaction for the duration of its
/// future, which a `FnMut`-generic signature cannot express without GATs.
/// `$body` takes `&DatabaseTransaction` and returns `Result<T, UpsertErr>`.
macro_rules! txn_retry_loop {
    ($self:expr, $body:expr) => {{
        use sea_orm::TransactionTrait as _;
        let mut retries = 0u32;
        loop {
            let txn = $self
                .db
                .begin()
                .await
                .map_err(::landscape_common::database::error::DbError::database)?;
            let result = $body(&txn).await;
            match result {
                Ok(value) => match txn.commit().await {
                    Ok(()) => return Ok(value),
                    Err(err) if $crate::writer::is_retryable_db_error(&err) => {
                        // A failed COMMIT terminates the transaction; nothing to roll back.
                        retries += 1;
                        if retries >= $crate::writer::MAX_RETRIES {
                            return Err($crate::writer::upsert_retry_exhausted(
                                $crate::writer::retryable_code(&err).unwrap_or_default(),
                            ));
                        }
                        tokio::time::sleep($crate::writer::retry_delay(retries)).await;
                    }
                    Err(err) => {
                        return Err(::landscape_common::database::error::DbError::database(err));
                    }
                },
                Err($crate::writer::UpsertErr::Conflict) => {
                    $crate::writer::rollback_txn(txn).await;
                    return Err(::landscape_common::database::error::DbError::Conflict);
                }
                Err($crate::writer::UpsertErr::Retry(code)) => {
                    $crate::writer::rollback_txn(txn).await;
                    retries += 1;
                    if retries >= $crate::writer::MAX_RETRIES {
                        return Err($crate::writer::upsert_retry_exhausted(code));
                    }
                    tokio::time::sleep($crate::writer::retry_delay(retries)).await;
                }
                Err($crate::writer::UpsertErr::Database(e)) => {
                    $crate::writer::rollback_txn(txn).await;
                    return Err(e);
                }
            }
        }
    }};
}

pub(crate) use txn_retry_loop;

/// Max attempts for a retryable write race.
///
/// In WAL mode an upgrade from an open read transaction whose write lock is
/// merely *held* by another transaction fails immediately with SQLITE_BUSY (5):
/// SQLite skips the busy handler there (`sqlite3BtreeBeginTrans` only retries
/// through it while no read transaction is open, to avoid read-vs-write
/// deadlocks), so this loop is the only wait such upgrades get. Its total
/// budget must therefore comfortably exceed a rival transaction's lock-hold
/// time — our writes span several await points, and a starved runtime thread
/// can stretch a rival into the tens of milliseconds. 12 attempts with the
/// backoff below give ~1.3s; the previous 5 attempts / ~35ms budget let a
/// loaded test runner starve the winner past the loser's retries, surfacing
/// "concurrent write retry exhausted" instead of `DbError::Conflict`.
pub(crate) const MAX_RETRIES: u32 = 12;

/// Per-retry backoff cap; delays are jitter + min(2^retries, this cap) ms.
const RETRY_BACKOFF_CAP_MS: u64 = 256;

/// Bounded random sleep (1-8ms jitter plus exponential backoff) before
/// retrying a write race. The first retries stay millisecond-scale — a racing
/// writer usually commits quickly and the loser converges on its first retry —
/// while sustained lock contention backs off up to `RETRY_BACKOFF_CAP_MS`.
/// Entropy mixes a global counter with the wall clock so two racing
/// writers can never reproduce each other's retry rhythm.
pub(crate) fn retry_delay(retries: u32) -> std::time::Duration {
    static RETRY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = RETRY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time is before UNIX_EPOCH")
        .subsec_nanos();
    // splitmix64-style mixing: spreads the sequential counter over the jitter range
    let entropy = (ns as u64) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let jitter_ms = 1 + (entropy % 8);
    let backoff_ms = RETRY_BACKOFF_CAP_MS.min(1u64 << retries.min(16));
    std::time::Duration::from_millis(jitter_ms + backoff_ms)
}

/// Outcome of one transactional write attempt.
pub(crate) enum UpsertErr {
    /// Optimistic-lock mismatch: stored `update_at` differs from the incoming one.
    Conflict,
    /// Retryable transient failure: another transaction committed the same
    /// primary key after our snapshot (SQLITE_CONSTRAINT_PRIMARYKEY), or the
    /// write hit a WAL lock/snapshot race (SQLITE_BUSY / SQLITE_BUSY_SNAPSHOT).
    /// The caller must roll back and retry the whole batch in a fresh transaction.
    /// Carries the sqlite result code for diagnostics.
    Retry(String),
    /// Fatal database error.
    Database(DbError),
}

impl From<DbErr> for UpsertErr {
    fn from(err: DbErr) -> Self {
        // Classify at conversion time so no `?` site can bypass the retry loop:
        // any statement inside the transaction can hit a retryable SQLite race.
        if is_retryable_db_error(&err) {
            UpsertErr::Retry(retryable_code(&err).unwrap_or_default())
        } else {
            UpsertErr::Database(DbError::database(err))
        }
    }
}

impl From<DbError> for UpsertErr {
    fn from(err: DbError) -> Self {
        match err {
            DbError::Conflict => UpsertErr::Conflict,
            DbError::Database(ref inner) => {
                if let Some(db_err) = inner.downcast_ref::<DbErr>()
                    && is_retryable_db_error(db_err)
                {
                    return UpsertErr::Retry(retryable_code(db_err).unwrap_or_default());
                }
                UpsertErr::Database(err)
            }
            other => UpsertErr::Database(other),
        }
    }
}

/// Generic writer: folds "read old value + validate + write" into a single
/// transaction. Every write reads `old` in the same snapshot as the write,
/// refreshes `update_at` server-side; batch writes are all-or-nothing.
///
/// SQLite-only: retry classification and WAL semantics assume the SQLite
/// backend (see `is_retryable_code`). Postgres would need its own handling
/// (serialization failures etc.).
pub(crate) struct StoreWriter<'a, E, D> {
    db: &'a DatabaseConnection,
    _marker: PhantomData<(E, D)>,
}

impl<'a, E, D> StoreWriter<'a, E, D> {
    pub(crate) fn new(db: &'a DatabaseConnection) -> Self {
        Self { db, _marker: PhantomData }
    }
}

impl<E, D> StoreWriter<'_, E, D>
where
    E: EntityTrait,
    E::Model: FromQueryResult + IntoActiveModel<E::ActiveModel> + Clone + Send,
    E::ActiveModel: ActiveModelTrait<Entity = E> + ActiveModelBehavior + Send,
    D: Into<E::ActiveModel>
        + TryFromModel<E::Model>
        + UpdateActiveModel<E::ActiveModel>
        + LandscapeDBStore<IdTypeOf<E>>
        + Clone
        + Send
        + Sync
        + Debug,
    IdTypeOf<E>: Clone + Eq + std::hash::Hash + Send + Sync,
{
    /// Lists all rows.
    pub(crate) async fn list(&self) -> Result<Vec<D>, DbError> {
        let models = <E as EntityTrait>::find().all(self.db).await.map_err(DbError::database)?;
        models.into_iter().map(D::try_from_model).collect()
    }

    /// Reads a single row; `Ok(None)` if the id is missing.
    pub(crate) async fn find_by_id(&self, id: IdTypeOf<E>) -> Result<Option<D>, DbError> {
        let model =
            <E as EntityTrait>::find_by_id(id).one(self.db).await.map_err(DbError::database)?;
        model.map(D::try_from_model).transpose()
    }

    pub(crate) async fn write_unchecked(
        &self,
        config: D,
        mode: InternalWriteMode,
    ) -> Result<Change<D>, DbError> {
        txn_retry_loop!(self, |txn| Self::write_unchecked_in_tx(txn, config.clone(), mode))
    }

    /// Validated optimistic-lock write: pure `ValidatableConfig` runs first,
    /// then normalization, change and snapshot checks, and the conditional
    /// write execute atomically inside one transaction.
    pub(crate) async fn checked_write<V>(
        &self,
        validator: &V,
        config: D,
        mode: WriteMode,
    ) -> Result<Change<D>, DbError>
    where
        D: ValidatableConfig,
        V: RepoValidator<D>,
    {
        <D as ValidatableConfig>::validate(&config)?;
        let config_ref = &config;
        txn_retry_loop!(self, |txn| {
            Self::checked_write_in_tx(txn, validator, config_ref.clone(), mode)
        })
    }

    /// Batch blind upsert; all succeed or all roll back in a single transaction.
    pub(crate) async fn upsert_many_unchecked(
        &self,
        configs: Vec<D>,
    ) -> Result<Vec<Change<D>>, DbError> {
        txn_retry_loop!(self, |txn| self.upsert_many_inner(txn, &configs))
    }

    /// Batch validated optimistic-lock write; each item is validated and
    /// written sequentially inside one transaction so intra-batch conflicts
    /// are caught and any failure rolls back the entire batch.
    pub(crate) async fn checked_write_many<V>(
        &self,
        validator: &V,
        configs: Vec<D>,
        mode: WriteMode,
    ) -> Result<Vec<Change<D>>, DbError>
    where
        D: ValidatableConfig,
        V: RepoValidator<D>,
    {
        for config in &configs {
            <D as ValidatableConfig>::validate(config)?;
        }
        let configs_ref = &configs;
        txn_retry_loop!(self, |txn| async move {
            let mut changes = Vec::with_capacity(configs_ref.len());
            for config in configs_ref {
                changes
                    .push(Self::checked_write_in_tx(txn, validator, config.clone(), mode).await?);
            }
            Ok(changes)
        })
    }

    /// Read, run [`RepoValidator::before_delete`] (reference checks or cascade
    /// cleanup), and delete within one transaction.
    pub(crate) async fn delete_and_get<V>(
        &self,
        validator: &V,
        id: IdTypeOf<E>,
    ) -> Result<Option<D>, DbError>
    where
        V: RepoValidator<D>,
    {
        let id_ref = &id;
        txn_retry_loop!(self, |txn| Self::delete_and_get_in_tx(txn, validator, id_ref.clone()))
    }

    pub(crate) async fn write_unchecked_in_tx(
        txn: &DatabaseTransaction,
        config: D,
        mode: InternalWriteMode,
    ) -> Result<Change<D>, UpsertErr> {
        let old = E::find_by_id(config.get_id()).one(txn).await?;
        match (mode, old.is_some()) {
            (InternalWriteMode::Insert, true) => return Err(UpsertErr::Conflict),
            (InternalWriteMode::Update, false) => {
                return Err(DbError::Validation(
                    landscape_common::database::ServiceConfigError::NotFound {
                        service_name: "Config",
                    },
                )
                .into());
            }
            _ => {}
        }
        Self::write_inner(txn, config, old, false).await
    }

    /// Composite operations validate content once before entering the retry loop.
    pub(crate) async fn checked_write_in_tx<V: RepoValidator<D>>(
        txn: &DatabaseTransaction,
        validator: &V,
        mut config: D,
        mode: WriteMode,
    ) -> Result<Change<D>, UpsertErr> {
        let old = E::find_by_id(config.get_id()).one(txn).await?;
        match (mode, old.is_some()) {
            (WriteMode::Insert, true) => return Err(UpsertErr::Conflict),
            (WriteMode::Update, false) => return Err(validator.missing(&config).into()),
            _ => {}
        }
        validator.check_zone(txn, &config).await?;
        validator
            .normalize(&crate::wan_link::repository::WanLinkNames::new(txn), &mut config)
            .await?;
        validator.validate_cross(txn, &mut config).await?;
        validator.validate_snapshot(txn, &config).await?;
        Self::write_inner(txn, config, old, true).await
    }

    /// Transaction-scoped read + `before_delete` + delete for composite
    /// multi-table operations.
    pub(crate) async fn delete_and_get_in_tx<V>(
        txn: &DatabaseTransaction,
        validator: &V,
        id: IdTypeOf<E>,
    ) -> Result<Option<D>, UpsertErr>
    where
        V: RepoValidator<D>,
    {
        let model = <E as EntityTrait>::find_by_id(id.clone()).one(txn).await?;
        if let Some(model) = model {
            let old: D = D::try_from_model(model)?;
            validator.before_delete(txn, &old).await?;
            <E as EntityTrait>::delete_by_id(id).exec(txn).await?;
            Ok(Some(old))
        } else {
            Ok(None)
        }
    }

    /// Batch read by id with a single `IN` query; preserves input order and
    /// duplicates, silently skips missing ids.
    pub(crate) async fn find_ids(&self, ids: Vec<IdTypeOf<E>>) -> Result<Vec<D>, DbError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let columns: Vec<_> = E::PrimaryKey::iter().map(PrimaryKeyToColumn::into_column).collect();
        let filter = if let [column] = columns.as_slice() {
            column.is_in(ids.iter().cloned().flat_map(|id| id.into_value_tuple()))
        } else {
            Expr::tuple(columns.into_iter().map(|col| Expr::col(col).into()))
                .in_tuples(ids.iter().cloned())
        };
        let models = E::find().filter(filter).all(self.db).await.map_err(DbError::database)?;

        let mut by_id: HashMap<IdTypeOf<E>, D> = HashMap::with_capacity(models.len());
        for model in models {
            let d: D = D::try_from_model(model)?;
            by_id.insert(d.get_id(), d);
        }

        Ok(ids.into_iter().filter_map(|id| by_id.get(&id).cloned()).collect())
    }

    /// Runs each upsert in `configs` inside one transaction; retry semantics
    /// are those of `txn_retry_loop!`.
    async fn upsert_many_inner(
        &self,
        txn: &DatabaseTransaction,
        configs: &[D],
    ) -> Result<Vec<Change<D>>, UpsertErr> {
        let mut changes = Vec::with_capacity(configs.len());
        for config in configs {
            changes.push(
                Self::write_unchecked_in_tx(txn, config.clone(), InternalWriteMode::Upsert).await?,
            );
        }
        Ok(changes)
    }

    async fn write_inner(
        txn: &DatabaseTransaction,
        mut config: D,
        old_model: Option<E::Model>,
        checked: bool,
    ) -> Result<Change<D>, UpsertErr> {
        let old: Option<D> =
            old_model.as_ref().map(|model| D::try_from_model(model.clone())).transpose()?;

        // Client-echoed version, used only for the optimistic-lock comparison.
        let incoming_ts = config.get_update_at();

        // The new version must be strictly increasing from the stored one
        // (`next_update_at`), and never derived from the client's `incoming_ts`,
        // which could be far in the future and poison every later bump.
        // A pure insert has no previous version, so the server clock defines it.
        let now = landscape_common::utils::time::get_f64_timestamp();
        let new_ts = match &old {
            Some(old) => old.next_update_at(now),
            None => now,
        };
        config.set_update_at(new_ts);

        if let Some(model) = old_model {
            if checked {
                // Atomic optimistic lock: the conditional UPDATE (WHERE update_at =
                // incoming_ts) closes the read-then-write race; a concurrent
                // committed write makes it affect zero rows → DbError::Conflict.
                let update_at_col = update_at_column::<E>();
                // Include every key column so one member cannot lock a sibling row.
                let mut update = E::update_many().col_expr(update_at_col, Expr::value(new_ts));
                for (key, value) in E::PrimaryKey::iter().zip(config.get_id().into_value_tuple()) {
                    update = update.filter(key.into_column().eq(value));
                }
                let locked = update.filter(update_at_col.eq(incoming_ts)).exec(txn).await?;
                if locked.rows_affected == 0 {
                    return Err(UpsertErr::Conflict);
                }
            }
            let mut active: E::ActiveModel = model.into_active_model();
            config.update(&mut active);
            let saved = active.update(txn).await?;
            Ok(Change { old, new: D::try_from_model(saved)? })
        } else {
            let active: E::ActiveModel = config.into();
            // `?` converts through `From<DbErr>`: a primary-key race or WAL
            // lock/snapshot contention surfaces as `UpsertErr::Retry`, anything
            // else as `UpsertErr::Database`.
            let saved = active.insert(txn).await?;
            Ok(Change { old: None, new: D::try_from_model(saved)? })
        }
    }
}

/// Locates the `update_at` column of an entity by name.
fn update_at_column<E: EntityTrait>() -> E::Column {
    E::Column::iter()
        .find(|col| col.as_str() == "update_at")
        .expect("entity must have an 'update_at' column")
}

/// Retryable SQLite result codes for concurrent-upsert races.
///
/// - `1555` SQLITE_CONSTRAINT_PRIMARYKEY: another txn inserted the same key
///   after our snapshot. Rechecking the key in a fresh transaction preserves intent.
/// - `5` / `517` SQLITE_BUSY / SQLITE_BUSY_SNAPSHOT: WAL write-lock contention
///   the busy_timeout handler cannot wait out; a fresh txn re-reads the snapshot.
///
/// Business unique keys (`2067` SQLITE_CONSTRAINT_UNIQUE, e.g. GeoSite `name`,
/// EnrolledDevice `mac`) are real conflicts, not races: deliberately not retried.
fn is_retryable_code(code: Option<&str>) -> bool {
    matches!(code, Some("1555") | Some("5") | Some("517"))
}

/// Server-allocated unique slots (such as `wan_links.link_chain_id`, assigned
/// inside `ActiveModel::before_save`) can collide when two concurrent first
/// inserts read the same free slot; retrying in a fresh txn picks the next slot.
fn is_server_allocated_unique_conflict(db_err: &dyn sea_orm::sqlx::error::DatabaseError) -> bool {
    db_err.code().as_deref() == Some("2067")
        && (db_err.message().contains("wan_links.link_chain_id")
            || db_err.message().contains("idx_wan_links_link_chain_id"))
}

pub(crate) fn is_retryable_db_error(err: &DbErr) -> bool {
    let runtime = match err {
        DbErr::Exec(runtime) | DbErr::Query(runtime) => runtime,
        _ => return false,
    };
    match runtime {
        RuntimeErr::SqlxError(sea_orm::sqlx::Error::Database(db_err)) => {
            is_retryable_code(db_err.code().as_deref())
                || is_server_allocated_unique_conflict(db_err.as_ref())
        }
        _ => false,
    }
}

pub(crate) fn retryable_code(err: &DbErr) -> Option<String> {
    let runtime = match err {
        DbErr::Exec(runtime) | DbErr::Query(runtime) => runtime,
        _ => return None,
    };
    match runtime {
        RuntimeErr::SqlxError(sea_orm::sqlx::Error::Database(db_err)) => {
            db_err.code().map(|c| c.to_string())
        }
        _ => None,
    }
}

pub(crate) fn upsert_retry_exhausted(code: String) -> DbError {
    tracing::warn!("write retry exhausted after {MAX_RETRIES} attempts (last db code {code})");
    DbError::database_msg("concurrent write retry exhausted")
}

pub(crate) async fn rollback_txn(txn: DatabaseTransaction) {
    if let Err(rollback_err) = txn.rollback().await {
        tracing::warn!("failed to rollback transaction: {rollback_err}");
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::error::DbError;
    use landscape_common::database::repository::LandscapeDBStore;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};

    use crate::iface::repository::NetIfaceRepository;
    use crate::provider::LandscapeDBServiceProvider;
    use crate::writer::{MAX_RETRIES, RETRY_BACKOFF_CAP_MS, is_retryable_code, retry_delay};

    fn iface(name: &str) -> NetworkIfaceConfig {
        NetworkIfaceConfig::crate_bridge(name.to_string(), Some(IfaceZoneType::Lan))
    }

    fn repo(provider: &LandscapeDBServiceProvider) -> NetIfaceRepository {
        provider.iface_store()
    }

    #[tokio::test]
    async fn upsert_inserts_new_config_with_fresh_timestamp() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        let config = iface("br0");
        let stale_ts = config.get_update_at();

        let change = store.upsert_unchecked(config).await.unwrap();

        assert!(change.old.is_none());
        assert_eq!(change.new.name, "br0");
        assert!(change.new.get_update_at() >= stale_ts);
    }

    #[tokio::test]
    async fn upsert_updates_existing_and_returns_old() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        store.upsert_unchecked(iface("br0")).await.unwrap();

        let mut updated = iface("br0");
        updated.zone_type = IfaceZoneType::Wan;
        let change = store.upsert_unchecked(updated).await.unwrap();

        let old = change.old.expect("old must be returned for existing row");
        assert_eq!(old.zone_type, IfaceZoneType::Lan);
        assert_eq!(change.new.zone_type, IfaceZoneType::Wan);
    }

    #[tokio::test]
    async fn update_rejects_stale_timestamp() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        let saved = store.upsert_unchecked(iface("br0")).await.unwrap().new;

        // resubmit with a stale update_at → conflict
        let mut stale = iface("br0");
        stale.set_update_at(saved.get_update_at() - 1.0);
        let result = store.update(stale).await;

        assert!(matches!(result, Err(DbError::Conflict)));
    }

    #[tokio::test]
    async fn update_succeeds_with_matching_timestamp() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        let saved = store.upsert_unchecked(iface("br0")).await.unwrap().new;

        let mut update = saved.clone();
        update.zone_type = IfaceZoneType::Wan;
        let change = store.update(update).await.unwrap();

        assert_eq!(change.old.unwrap().zone_type, IfaceZoneType::Lan);
        assert_eq!(change.new.zone_type, IfaceZoneType::Wan);
        assert!(change.new.get_update_at() > saved.get_update_at());
    }

    #[tokio::test]
    async fn insert_many_rolls_back_all_on_conflict() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        let saved = store.upsert_unchecked(iface("br0")).await.unwrap().new;

        // Even an exact version match cannot turn an insert into an update.
        let result = store.insert_many(vec![iface("br1"), saved]).await;

        assert!(matches!(result, Err(DbError::Conflict)));

        let all = store.list().await.unwrap();
        assert_eq!(all.len(), 1, "br1 must not survive the rollback");
        assert_eq!(all[0].name, "br0");
    }

    #[tokio::test]
    async fn update_many_rolls_back_on_missing_or_stale_rows() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        let first = store.insert(iface("br0")).await.unwrap().new;
        let second = store.insert(iface("br1")).await.unwrap().new;
        let mut edit = first.clone();
        edit.zone_type = IfaceZoneType::Wan;
        let next = store.update(second.clone()).await.unwrap().new;
        assert!(matches!(
            store.update_many(vec![edit.clone(), second]).await,
            Err(DbError::Conflict)
        ));
        let changes = store.update_many(vec![edit, next.clone()]).await.unwrap();
        assert_eq!(changes[0].old.as_ref().unwrap().get_update_at(), first.get_update_at());
        assert_eq!(changes[0].new.zone_type, IfaceZoneType::Wan);
        store.delete_and_get("br1".into()).await.unwrap();
        let before = changes[0].new.clone();
        assert!(matches!(
            store.update_many(vec![before.clone(), next]).await,
            Err(DbError::Validation(
                landscape_common::database::ServiceConfigError::NotFound { .. }
            ))
        ));
        assert_eq!(store.list().await.unwrap()[0].get_update_at(), before.get_update_at());
        assert!(store.find_by_id("br1".into()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn internal_writes_skip_version_checks_but_respect_keys() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        let saved = store.insert_unchecked(iface("br0")).await.unwrap().new;
        assert!(matches!(store.insert_unchecked(saved.clone()).await, Err(DbError::Conflict)));
        let mut edit = saved.clone();
        edit.set_update_at(0.0);
        let change = store.update_unchecked(edit).await.unwrap();
        assert!(change.new.get_update_at() > saved.get_update_at());
        assert!(store.update_unchecked(iface("missing")).await.is_err());
        assert_eq!(store.list().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn concurrent_inserts_do_not_overwrite_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("insert.db");
        let a = LandscapeDBServiceProvider::file_test_db(&path).await.iface_store();
        let b = LandscapeDBServiceProvider::file_test_db(&path).await.iface_store();
        let (a, b) = tokio::join!(a.insert(iface("br0")), b.insert(iface("br0")));
        assert!(matches!(
            (a, b),
            (Ok(_), Err(DbError::Conflict)) | (Err(DbError::Conflict), Ok(_))
        ));
    }

    #[tokio::test]
    async fn upsert_many_applies_all_in_one_txn() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);

        let changes = store
            .upsert_many_unchecked(vec![iface("br0"), iface("br1"), iface("br2")])
            .await
            .unwrap();

        assert_eq!(changes.len(), 3);
        assert!(changes.iter().all(|c| c.old.is_none()));
        assert_eq!(store.list().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn delete_and_get_returns_deleted_value() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        store.upsert_unchecked(iface("br0")).await.unwrap();

        let deleted = store.delete_and_get("br0".to_string()).await.unwrap();

        assert_eq!(deleted.unwrap().name, "br0");
        assert!(store.find_by_id("br0".to_string()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn delete_and_get_returns_none_for_missing() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);

        assert!(store.delete_and_get("nope".to_string()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn find_ids_keeps_input_order_and_skips_missing() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        store.upsert_many_unchecked(vec![iface("br0"), iface("br1"), iface("br2")]).await.unwrap();

        let found = store
            .find_ids(vec!["br2".to_string(), "missing".to_string(), "br0".to_string()])
            .await
            .unwrap();

        let names: Vec<_> = found.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["br2", "br0"]);
    }

    #[tokio::test]
    async fn find_ids_keeps_duplicate_ids() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);
        store.upsert_many_unchecked(vec![iface("br0"), iface("br1")]).await.unwrap();

        let found = store
            .find_ids(vec!["br0".to_string(), "br1".to_string(), "br0".to_string()])
            .await
            .unwrap();

        let names: Vec<_> = found.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["br0", "br1", "br0"]);
    }

    #[tokio::test]
    async fn find_ids_empty_input_returns_empty() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);

        assert!(store.find_ids(vec![]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn update_at_is_strictly_incremental_on_rapid_writes() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);

        // Back-to-back writes commonly land in the same millisecond; the second
        // version must still be strictly greater than the first.
        let first = store.upsert_unchecked(iface("br0")).await.unwrap().new;
        let second = store.upsert_unchecked(iface("br0")).await.unwrap().new;

        assert!(second.get_update_at() > first.get_update_at());

        // A stale client re-submitting the first version must lose.
        let mut stale = iface("br0");
        stale.set_update_at(first.get_update_at());
        assert!(matches!(store.update(stale).await, Err(DbError::Conflict)));
    }

    #[tokio::test]
    async fn concurrent_upsert_of_same_new_id_both_succeed() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let store = repo(&provider);

        // One connection serializes the pool, but the second upsert must still
        // collapse into an update instead of surfacing a constraint error.
        let store_a = store.clone();
        let store_b = store.clone();
        let (a, b) = tokio::join!(
            store_a.upsert_unchecked(iface("br0")),
            store_b.upsert_unchecked(iface("br0")),
        );

        a.unwrap();
        b.unwrap();
        let all = store.list().await.unwrap();
        assert_eq!(all.len(), 1, "concurrent inserts of the same id must collapse into one row");
    }

    #[tokio::test]
    async fn concurrent_upsert_same_new_id_across_connections_collapses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("concurrent.db");

        // Smoke test, not a deterministic race assertion: retry classification
        // (1555/5/517) is deterministically covered by
        // `retryable_codes_cover_pk_races_and_wal_busy`; this only proves that
        // multi-connection contention converges to one row without 500s.
        // (Flaked the same way as the checked-upsert test below before the
        // retry budget was widened — see the stability note there.)
        let (a, b) = {
            let provider_a = LandscapeDBServiceProvider::file_test_db(&path).await;
            let provider_b = LandscapeDBServiceProvider::file_test_db(&path).await;
            let store_a = provider_a.iface_store();
            let store_b = provider_b.iface_store();
            tokio::join!(
                store_a.upsert_unchecked(iface("br0")),
                store_b.upsert_unchecked(iface("br0")),
            )
        };

        a.unwrap();
        b.unwrap();

        let provider = LandscapeDBServiceProvider::file_test_db(&path).await;
        let all = provider.iface_store().list().await.unwrap();
        assert_eq!(
            all.len(),
            1,
            "concurrent inserts across connections must collapse into one row"
        );
    }

    #[tokio::test]
    async fn concurrent_update_on_existing_row_exactly_one_wins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checked.db");

        // Deterministic optimistic-lock assertion (the update path always bumps
        // the version strictly above the stored one): two writers submitting the
        // same base version must produce exactly one success and one
        // DbError::Conflict — a lost update would silently let both succeed.
        //
        // Stability note (used to flake ~1-in-3 under the parallel suite while
        // passing standalone): `write_inner` reads before it writes, so the
        // UPDATE is a WAL read-to-write upgrade. While the rival writer merely
        // HOLDS the write lock, SQLite returns SQLITE_BUSY (code 5) immediately
        // — busy_timeout is deliberately skipped for such upgrades (deadlock
        // avoidance in sqlite3BtreeBeginTrans: the busy handler only retries
        // while no read transaction is open). The loser's only wait is the
        // txn_retry_loop budget, which used to be ~35ms over 5 attempts —
        // shorter than a winner stretched across await points on a starved
        // runtime thread, so the loser exhausted retries and returned a
        // Database error instead of Conflict (log: "last db code 5"). The
        // ~1.3s budget in MAX_RETRIES/retry_delay removes both that 500-class
        // bug and this flake: exhausting now requires a rival to hold the
        // write lock for over a second.
        let base = {
            let provider = LandscapeDBServiceProvider::file_test_db(&path).await;
            provider.iface_store().upsert_unchecked(iface("br0")).await.unwrap().new
        };
        let (a, b) = {
            let provider_a = LandscapeDBServiceProvider::file_test_db(&path).await;
            let provider_b = LandscapeDBServiceProvider::file_test_db(&path).await;
            let store_a = provider_a.iface_store();
            let store_b = provider_b.iface_store();
            tokio::join!(store_a.update(base.clone()), store_b.update(base.clone()),)
        };

        let successes = [&a, &b].iter().filter(|r| r.is_ok()).count();
        let conflicts = [&a, &b].iter().filter(|r| matches!(r, Err(DbError::Conflict))).count();
        assert_eq!(successes, 1, "exactly one writer must win");
        assert_eq!(conflicts, 1, "the loser must get DbError::Conflict, not a 500");

        let provider = LandscapeDBServiceProvider::file_test_db(&path).await;
        let all = provider.iface_store().list().await.unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].get_update_at() > base.get_update_at(), "version must be bumped");
    }

    #[test]
    fn retryable_codes_cover_pk_races_and_wal_busy() {
        // SQLITE_CONSTRAINT_PRIMARYKEY: concurrent insert of the same id
        assert!(is_retryable_code(Some("1555")));
        // SQLITE_BUSY / SQLITE_BUSY_SNAPSHOT: WAL write-lock/snapshot races
        assert!(is_retryable_code(Some("5")));
        assert!(is_retryable_code(Some("517")));
        // Business unique keys (GeoSite name, EnrolledDevice mac) are real
        // conflicts, not races: must NOT be retried
        assert!(!is_retryable_code(Some("2067")));
        assert!(!is_retryable_code(Some("19")));
        assert!(!is_retryable_code(None));
    }

    #[test]
    fn retry_budget_outlasts_rival_lock_hold() {
        // 12 attempts = 1 initial + 11 slept retries (retries 1..MAX_RETRIES).
        let mut total = std::time::Duration::ZERO;
        for retries in 1..MAX_RETRIES {
            let delay = retry_delay(retries);
            assert!(
                delay <= std::time::Duration::from_millis(RETRY_BACKOFF_CAP_MS + 8),
                "per-retry delay must stay within backoff cap + max jitter"
            );
            total += delay;
        }
        // The budget is the only wait a WAL read-to-write upgrade gets
        // (busy_timeout is skipped there), so it must exceed a rival
        // transaction's lock-hold time; ~35ms proved too small.
        assert!(total >= std::time::Duration::from_millis(1_000));
        // Common case: a racing writer commits quickly, so the first retries
        // must not add meaningful latency.
        assert!(retry_delay(1) <= std::time::Duration::from_millis(2 + 8));
    }
}
