use std::{path::Path, time::Duration};

use landscape_common::{
    LANDSCAPE_GEO_CACHE_DIR, database::error::DbError, utils::time::get_f64_timestamp,
};
use sqlx::{
    Sqlite, SqliteConnection, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use super::{CacheWriteOutcome, db_err};

/// Bump when the DDL below changes. A version mismatch drops and rebuilds the
/// database; the cache is derivable from raw or snapshot sources, no migration needed.
const SITE_CACHE_SCHEMA_VERSION: i64 = 2;
const IP_CACHE_SCHEMA_VERSION: i64 = 1;

const POOL_MAX_CONNECTIONS: u32 = 3;

const ENTRIES_DDL: &str = "
CREATE TABLE IF NOT EXISTS geo_cache_entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    geo_key      TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    updated_at   REAL NOT NULL,
    UNIQUE (name, geo_key)
);";

const SITE_DDL: &str = "
CREATE TABLE IF NOT EXISTS geo_site_rules (
    entry_id   INTEGER NOT NULL REFERENCES geo_cache_entries(id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    match_type INTEGER NOT NULL,
    domain     TEXT NOT NULL,
    attributes TEXT,
    pattern_valid INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (entry_id, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_site_rules_lookup ON geo_site_rules (match_type, domain);";

const IP_DDL: &str = "
CREATE TABLE IF NOT EXISTS geo_ip_cidrs (
    entry_id      INTEGER NOT NULL REFERENCES geo_cache_entries(id) ON DELETE CASCADE,
    seq           INTEGER NOT NULL,
    family        INTEGER NOT NULL,
    prefix_len    INTEGER NOT NULL,
    network       BLOB NOT NULL,
    reverse_match INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (entry_id, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_ip_cidrs_lookup ON geo_ip_cidrs (family, prefix_len, network);";

/// Boot-time open failures can be transient (mount not ready, disk busy), so
/// all of them are retried with a bounded backoff.
const MAX_CONNECT_ATTEMPTS: usize = 5;
const CONNECT_BACKOFF_START: Duration = Duration::from_secs(1);
const CONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Openers for the two geo cache databases; runtime-derived data kept
/// deliberately outside the main config database.
pub struct GeoCacheDatabase;

impl GeoCacheDatabase {
    /// `{land_home}/geo/cache/site.sqlite`
    pub async fn open_site(land_home: &Path) -> Result<sqlx::SqlitePool, DbError> {
        Self::open(
            &land_home.join(LANDSCAPE_GEO_CACHE_DIR).join("site.sqlite"),
            SITE_CACHE_SCHEMA_VERSION,
            &[ENTRIES_DDL, SITE_DDL],
        )
        .await
    }

    /// `{land_home}/geo/cache/ip.sqlite`
    pub async fn open_ip(land_home: &Path) -> Result<sqlx::SqlitePool, DbError> {
        Self::open(
            &land_home.join(LANDSCAPE_GEO_CACHE_DIR).join("ip.sqlite"),
            IP_CACHE_SCHEMA_VERSION,
            &[ENTRIES_DDL, IP_DDL],
        )
        .await
    }

    /// Fresh in-memory site cache database (tests and standalone tooling).
    pub async fn site_mem() -> sqlx::SqlitePool {
        Self::mem(SITE_CACHE_SCHEMA_VERSION, &[ENTRIES_DDL, SITE_DDL]).await
    }

    /// Fresh in-memory IP cache database (tests and standalone tooling).
    pub async fn ip_mem() -> sqlx::SqlitePool {
        Self::mem(IP_CACHE_SCHEMA_VERSION, &[ENTRIES_DDL, IP_DDL]).await
    }

    async fn mem(schema_version: i64, ddl: &[&str]) -> sqlx::SqlitePool {
        // Reaping the only connection also drops the entire database.
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(true)
            .page_size(8192)
            .with_regexp();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .max_lifetime(None)
            .idle_timeout(None)
            .test_before_acquire(false)
            .connect_with(options)
            .await
            .expect("in-memory geo cache db connect failed");
        Self::bootstrap(&pool, schema_version, ddl).await.expect("bootstrap failed");
        pool
    }

    async fn open(
        path: &Path,
        schema_version: i64,
        ddl: &[&str],
    ) -> Result<sqlx::SqlitePool, DbError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            // CASCADE deletes in the repositories rely on this
            .foreign_keys(true)
            .page_size(8192)
            // registers the REGEXP function on every pooled connection;
            // the site lookup query depends on it
            .with_regexp();
        let pool = Self::connect_with_retry(options).await?;
        Self::bootstrap(&pool, schema_version, ddl).await?;
        Ok(pool)
    }

    async fn connect_with_retry(
        options: SqliteConnectOptions,
    ) -> Result<sqlx::SqlitePool, DbError> {
        let mut backoff = CONNECT_BACKOFF_START;
        let mut last_err = None;

        for attempt in 1..=MAX_CONNECT_ATTEMPTS {
            match SqlitePoolOptions::new()
                .max_connections(POOL_MAX_CONNECTIONS)
                .connect_with(options.clone())
                .await
            {
                Ok(pool) => return Ok(pool),
                Err(err) => {
                    tracing::error!(
                        "geo cache db connection attempt {}/{} failed: {err:?}",
                        attempt,
                        MAX_CONNECT_ATTEMPTS
                    );
                    last_err = Some(err);
                    if attempt < MAX_CONNECT_ATTEMPTS {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(CONNECT_BACKOFF_MAX);
                    }
                }
            }
        }

        Err(DbError::Internal(format!(
            "geo cache db connect failed: {}",
            last_err.expect("at least one attempt was made")
        )))
    }

    /// Idempotent bootstrap keyed on `PRAGMA user_version`: a mismatch
    /// (including a fresh 0) drops and recreates the cache, a match is a
    /// no-op through `IF NOT EXISTS`.
    async fn bootstrap(
        pool: &sqlx::SqlitePool,
        schema_version: i64,
        ddl: &[&str],
    ) -> Result<(), DbError> {
        // Serialize the version check with rebuilds by other openers.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(db_err)?;
        let current: i64 =
            sqlx::query_scalar("PRAGMA user_version").fetch_one(&mut *tx).await.map_err(db_err)?;

        if current != schema_version {
            // children first: entries cannot drop while rules reference them
            sqlx::raw_sql(
                "DROP TABLE IF EXISTS geo_site_rules; \
                 DROP TABLE IF EXISTS geo_ip_cidrs; \
                 DROP TABLE IF EXISTS geo_cache_entries;",
            )
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        for statement in ddl {
            sqlx::raw_sql(statement).execute(&mut *tx).await.map_err(db_err)?;
        }
        sqlx::raw_sql(&format!("PRAGMA user_version = {schema_version}"))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        Ok(())
    }
}

pub(super) async fn entry_header(
    conn: &mut SqliteConnection,
    name: &str,
    geo_key: &str,
) -> Result<Option<(i64, String)>, DbError> {
    sqlx::query_as("SELECT id, content_hash FROM geo_cache_entries WHERE name = ? AND geo_key = ?")
        .bind(name)
        .bind(geo_key)
        .fetch_optional(conn)
        .await
        .map_err(db_err)
}

pub(super) enum CacheTable {
    Site,
    Ip,
}

/// The same per-entry transaction backs direct uploads and streams.
/// A skipped write releases its connection immediately. Dropping a pending
/// replacement (including an interrupted stream) rolls it back.
pub(super) enum EntryWrite {
    Unchanged,
    Pending {
        tx: Transaction<'static, Sqlite>,
        entry_id: i64,
        next_seq: i64,
        outcome: CacheWriteOutcome,
    },
}

impl EntryWrite {
    pub(super) async fn begin(
        pool: &SqlitePool,
        table: CacheTable,
        name: &str,
        geo_key: &str,
        content_hash: &str,
    ) -> Result<Self, DbError> {
        // Reserve the writer before reading the old hash. Upgrading a
        // deferred read after a competing WAL commit can fail immediately.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(db_err)?;
        let (entry_id, outcome) = match entry_header(&mut tx, name, geo_key).await? {
            Some((_, old)) if old == content_hash => {
                tx.commit().await.map_err(db_err)?;
                return Ok(Self::Unchanged);
            }
            Some((id, _)) => {
                sqlx::query(
                    "UPDATE geo_cache_entries SET content_hash = ?, updated_at = ? WHERE id = ?",
                )
                .bind(content_hash)
                .bind(get_f64_timestamp())
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                let delete = match table {
                    CacheTable::Site => "DELETE FROM geo_site_rules WHERE entry_id = ?",
                    CacheTable::Ip => "DELETE FROM geo_ip_cidrs WHERE entry_id = ?",
                };
                sqlx::query(delete).bind(id).execute(&mut *tx).await.map_err(db_err)?;
                (id, CacheWriteOutcome::Updated)
            }
            None => {
                let id = sqlx::query_scalar(
                    "INSERT INTO geo_cache_entries (name, geo_key, content_hash, updated_at)
                     VALUES (?, ?, ?, ?) RETURNING id",
                )
                .bind(name)
                .bind(geo_key)
                .bind(content_hash)
                .bind(get_f64_timestamp())
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
                (id, CacheWriteOutcome::Inserted)
            }
        };
        Ok(Self::Pending { tx, entry_id, next_seq: 0, outcome })
    }

    pub(super) fn chunk(
        &mut self,
        len: usize,
    ) -> Result<Option<(&mut SqliteConnection, i64, i64)>, DbError> {
        let Self::Pending { tx, entry_id, next_seq, .. } = self else {
            return Ok(None);
        };
        let base = *next_seq;
        *next_seq = base
            .checked_add(len as i64)
            .ok_or_else(|| DbError::Internal("geo cache sequence overflow".to_string()))?;
        Ok(Some((tx, *entry_id, base)))
    }

    pub(super) async fn finish(self) -> Result<CacheWriteOutcome, DbError> {
        match self {
            Self::Unchanged => Ok(CacheWriteOutcome::Unchanged),
            Self::Pending { tx, outcome, .. } => {
                tx.commit().await.map_err(db_err)?;
                Ok(outcome)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::GeoCacheDatabase;

    #[tokio::test]
    async fn in_memory_pools_never_reap_the_only_connection() {
        for pool in [GeoCacheDatabase::site_mem().await, GeoCacheDatabase::ip_mem().await] {
            assert_eq!(pool.options().get_max_connections(), 1);
            assert_eq!(pool.options().get_max_lifetime(), None);
            assert_eq!(pool.options().get_idle_timeout(), None);
        }
    }

    #[tokio::test]
    async fn reopening_with_same_schema_version_keeps_data() {
        let dir = tempdir().unwrap();
        let land_home = dir.path().to_path_buf();

        {
            let pool = GeoCacheDatabase::open_site(&land_home).await.unwrap();
            sqlx::query("INSERT INTO geo_cache_entries (name, geo_key, content_hash, updated_at) VALUES ('geosite', 'CN', 'h1', 0.0)")
                .execute(&pool)
                .await
                .unwrap();
        }

        let pool = GeoCacheDatabase::open_site(&land_home).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM geo_cache_entries")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn schema_version_mismatch_rebuilds_from_scratch() {
        let dir = tempdir().unwrap();
        let land_home = dir.path().to_path_buf();

        let pool = GeoCacheDatabase::open_ip(&land_home).await.unwrap();
        sqlx::query("INSERT INTO geo_cache_entries (name, geo_key, content_hash, updated_at) VALUES ('geoip', 'US', 'h1', 0.0)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("PRAGMA user_version = 999").execute(&pool).await.unwrap();
        pool.close().await;

        let pool = GeoCacheDatabase::open_ip(&land_home).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM geo_cache_entries")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        // tables were recreated, not just emptied
        let version: i64 =
            sqlx::query_scalar("PRAGMA user_version").fetch_one(&pool).await.unwrap();
        assert_eq!(version, 1);
    }
}
