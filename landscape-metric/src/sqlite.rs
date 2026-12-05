use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::BoxFuture;
use sqlx::pool::PoolConnectionMetadata;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{Acquire, Row, SqlitePool};

/// cleanup 路径单次容量强制的删除行数预算。
pub(crate) const CLEANUP_MAX_DELETE_ROWS: u64 = 100_000;
/// SQLITE_FULL 热路径回收的单次删除行数预算(控制写入路径延迟)。
pub(crate) const HOT_RECLAIM_MAX_DELETE_ROWS: u64 = 10_000;

/// SQLITE_BUSY(写锁被其他连接瞬时占用)的有限重试次数;之后才丢弃批次。
/// 单次尝试本身最多等 busy_timeout(5s),重试覆盖锁在数秒内释放的场景。
const BUSY_RETRY_ATTEMPTS: usize = 3;
/// 每次 BUSY 重试前的退避延迟。
const BUSY_RETRY_DELAYS_MS: [u64; BUSY_RETRY_ATTEMPTS] = [200, 1_000, 2_000];

/// 库文件按版本号命名:结构变更时递增 `LANDSCAPE_METRIC_DB_VERSION` 即得新库,
/// 旧库文件不再读写(见 `landscape_common::LANDSCAPE_METRIC_DB_VERSION` 的注释约定)。
pub(crate) fn db_path(base_path: &Path, name: &str) -> PathBuf {
    let version = landscape_common::LANDSCAPE_METRIC_DB_VERSION;
    base_path.join(format!("metrics_v{version}_{name}.sqlite"))
}

pub(crate) fn ensure_dir(base_path: &Path) -> Result<(), String> {
    if !base_path.exists() {
        std::fs::create_dir_all(base_path).map_err(|error| {
            format!(
                "failed to create persistent metric directory {}: {}",
                base_path.display(),
                error
            )
        })?;
    }
    Ok(())
}

/// 读(web 查询)与写(worker 批量写入/cleanup 大范围删除)并发,
/// 必须用 WAL + synchronous=NORMAL 避免读在写入期间报 SQLITE_BUSY。
pub(crate) fn connect_options(path: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5))
}

async fn apply_connection_pragmas(
    conn: &mut SqliteConnection,
    max_bytes: u64,
) -> Result<(), sqlx::Error> {
    // 尽力而为:auto_vacuum 仅对空库(首次创建)生效,WAL 先于该 pragma 落盘时会被
    // 静默忽略;真正约束容量的是 max_page_count(硬顶) + 删除后 freelist 复用。
    sqlx::query("PRAGMA auto_vacuum = INCREMENTAL").execute(&mut *conn).await?;
    let page_size =
        sqlx::query("PRAGMA page_size").fetch_one(&mut *conn).await?.get::<i64, _>(0).max(1) as u64;
    if max_bytes > 0 {
        // WAL 预留按上限缩放:小上限下若仍预留固定 16MB,主库预算会被压到 1 页,
        // 任何写入都直接 SQLITE_FULL,数据库形同不可用。
        const WAL_RESERVE_BYTES: u64 = 16 * 1024 * 1024;
        let wal_reserve = WAL_RESERVE_BYTES.min(max_bytes / 2).max(page_size);
        let main_budget = max_bytes.saturating_sub(wal_reserve).max(page_size * 256);
        let max_pages = main_budget.div_ceil(page_size);
        sqlx::query(&format!("PRAGMA max_page_count = {max_pages}")).execute(&mut *conn).await?;
        sqlx::query(&format!("PRAGMA journal_size_limit = {wal_reserve}"))
            .execute(&mut *conn)
            .await?;
        let autocheckpoint_pages = wal_reserve.div_ceil(page_size);
        sqlx::query(&format!("PRAGMA wal_autocheckpoint = {autocheckpoint_pages}"))
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// 连接级 PRAGMA 必须逐连接应用:`max_page_count` / `journal_size_limit` 是
/// per-connection 设置,若只配置池的首条连接,其余连接可绕过容量上限,
/// SQLITE_FULL(及热回收)将无法触发。
fn connection_pragmas(
    max_bytes: u64,
) -> impl Fn(&mut SqliteConnection, PoolConnectionMetadata) -> BoxFuture<'_, Result<(), sqlx::Error>>
+ Send
+ Sync {
    move |conn, _meta| Box::pin(apply_connection_pragmas(conn, max_bytes))
}

pub(crate) async fn open_pool(
    path: &Path,
    label: &str,
    max_connections: u32,
    max_bytes: u64,
) -> Result<SqlitePool, String> {
    let options = connect_options(path);
    SqlitePoolOptions::new()
        .max_connections(max_connections)
        .after_connect(connection_pragmas(max_bytes))
        .connect_with(options)
        .await
        .map_err(|error| format!("failed to open {label} sqlite at {}: {}", path.display(), error))
}

/// 主库逻辑占用:(page_count - freelist_count) × page_size。
///
/// WAL 模式下已提交的删除立即可见(无需 checkpoint),是清理收敛判定的正确口径;
/// 物理文件尺寸在 checkpoint 前滞后,且在 auto_vacuum 非 INCREMENTAL 时永不缩小,
/// 不能用作循环收敛条件。
pub(crate) async fn logical_main_size_bytes(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
    let page_count =
        sqlx::query("PRAGMA page_count").fetch_one(pool).await?.get::<i64, _>(0).max(0) as u64;
    let freelist_count =
        sqlx::query("PRAGMA freelist_count").fetch_one(pool).await?.get::<i64, _>(0).max(0) as u64;
    let page_size =
        sqlx::query("PRAGMA page_size").fetch_one(pool).await?.get::<i64, _>(0).max(1) as u64;
    Ok(page_count.saturating_sub(freelist_count).saturating_mul(page_size))
}

/// SQLITE_FULL(13):数据库因容量上限(`max_page_count`)或磁盘空间不足而无法增长。
/// 写入路径据此触发热路径回收并重试一次。
pub(crate) fn is_sqlite_full(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db_error) => {
            db_error.code().as_deref() == Some("13")
                || db_error.message().to_lowercase().contains("database or disk is full")
        }
        _ => false,
    }
}

/// SQLITE_BUSY(5):写锁被其他连接瞬时占用,写入路径据此做有限重试。
pub(crate) fn is_sqlite_busy(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(db_error) if db_error.code().as_deref() == Some("5"))
}

/// 单事务执行写主体;失败时显式回滚(不依赖 Transaction Drop 的 fire-and-forget
/// 回滚——sqlx 0.8.6 中失败会被静默吞掉,连接可能带锁回池)。回滚失败或
/// commit 失败时直接丢弃连接,写锁随连接关闭释放。
pub(crate) async fn run_write_tx<T, D, F>(
    pool: &SqlitePool,
    data: D,
    body: F,
) -> Result<T, sqlx::Error>
where
    F: for<'c> FnOnce(&'c mut SqliteConnection, &'c D) -> BoxFuture<'c, Result<T, sqlx::Error>>,
{
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    match body(tx.as_mut(), &data).await {
        Ok(value) => match tx.commit().await {
            Ok(()) => Ok(value),
            Err(error) => {
                tracing::warn!(
                    "failed to commit sqlite write transaction, discarding connection to release the write lock: {}",
                    error
                );
                let _ = conn.close().await;
                Err(error)
            }
        },
        Err(error) => match tx.rollback().await {
            Ok(()) => Err(error),
            Err(rollback_error) => {
                tracing::error!(
                    "failed to rollback sqlite write transaction after write error \
                         (possible leaked write lock; restart the service if writes keep failing): {}",
                    rollback_error
                );
                let _ = conn.close().await;
                Err(error)
            }
        },
    }
}

pub(crate) async fn checkpoint_and_compact(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    // A truncate checkpoint reclaims completed WAL segments. It can report busy while a reader is
    // active; keep going so incremental_vacuum can still reclaim deleted pages.
    if let Err(error) = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").fetch_all(pool).await {
        tracing::warn!("sqlite checkpoint deferred (busy readers): {error}");
    }
    sqlx::query("PRAGMA incremental_vacuum(1024)").execute(pool).await?;
    Ok(())
}

/// 批量写入的公共容错模板:
/// - `SQLITE_FULL`:先执行一次热路径回收再重试一次;
/// - `SQLITE_BUSY`:有限退避重试;
/// - 其他错误或耗尽重试:记录日志并丢弃批次(不阻塞采集链路)。
pub(crate) async fn write_batch_with_retry<W, WFut, R, RFut>(
    label: &str,
    mut write: W,
    mut reclaim: R,
) -> bool
where
    W: FnMut() -> WFut,
    WFut: Future<Output = Result<(), sqlx::Error>>,
    R: FnMut() -> RFut,
    RFut: Future<Output = bool>,
{
    let mut busy_retries_left = BUSY_RETRY_ATTEMPTS;
    loop {
        match write().await {
            Ok(()) => return true,
            Err(error) => {
                if is_sqlite_full(&error) && reclaim().await {
                    if let Err(retry_error) = write().await {
                        tracing::error!(
                            "failed to write persistent {label} batch (retry after reclaim), dropping it: {retry_error}"
                        );
                        return false;
                    }
                    return true;
                }
                if is_sqlite_busy(&error) {
                    if busy_retries_left > 0 {
                        let attempt = BUSY_RETRY_ATTEMPTS - busy_retries_left + 1;
                        let delay = BUSY_RETRY_DELAYS_MS[attempt - 1];
                        tracing::warn!(
                            attempt,
                            "persistent {label} batch write blocked by sqlite lock (busy), \
                             retrying in {delay}ms: {error}"
                        );
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        busy_retries_left -= 1;
                        continue;
                    }
                    tracing::error!(
                        "failed to write persistent {label} batch after {BUSY_RETRY_ATTEMPTS} busy retries, \
                         dropping it (possible leaked write lock; restart the service \
                         if this keeps happening): {error}"
                    );
                    return false;
                }
                tracing::error!("failed to write persistent {label} batch, dropping it: {error}");
                return false;
            }
        }
    }
}

/// SQLITE_FULL 热路径回收公共模板:删除少量最旧数据并压缩,为重试腾出 freelist 空间。
pub(crate) async fn reclaim_space<F, Fut>(
    label: &str,
    pool: &SqlitePool,
    max_bytes: u64,
    enforce: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<u64, sqlx::Error>>,
{
    if max_bytes == 0 {
        // 未配置容量上限:SQLITE_FULL 说明磁盘真的满了,删数据也无法缩容。
        return false;
    }
    let deleted = match enforce().await {
        Ok(deleted) => deleted,
        Err(error) => {
            tracing::error!("failed to reclaim persistent {label} database space: {error}");
            return false;
        }
    };
    if deleted == 0 {
        return false;
    }
    if let Err(error) = checkpoint_and_compact(pool).await {
        tracing::warn!("failed to compact {label} sqlite: {error}");
    }
    true
}

/// cleanup 路径的容量控制公共模板:以上限的 90% 为目标提前清理最旧数据,
/// 并在删除预算耗尽仍超标时输出收敛告警。
pub(crate) async fn enforce_size_target<F, Fut>(
    label: &str,
    pool: &SqlitePool,
    db_path: &Path,
    max_bytes: u64,
    enforce: F,
) where
    F: FnOnce(u64) -> Fut,
    Fut: Future<Output = Result<u64, sqlx::Error>>,
{
    if max_bytes == 0 {
        return;
    }
    let target = max_bytes - max_bytes / 10;
    match enforce(target).await {
        Ok(deleted) => {
            if deleted > 0 {
                tracing::info!(
                    "phase=persistent_{label}.size_enforce deleted_rows={deleted} target_bytes={target}"
                );
            }
            match logical_main_size_bytes(pool).await {
                Ok(logical) if logical > target => {
                    tracing::warn!(
                        path = %db_path.display(),
                        logical_bytes = logical,
                        target_bytes = target,
                        "{label} metric database is still over the cleanup target; \
                         delete budget exhausted, will continue on the next round"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        "failed to measure {label} database size after cleanup: {error}"
                    );
                }
            }
        }
        Err(error) => {
            tracing::error!("failed to enforce persistent {label} database size: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::metric::dns::{DnsMetric, DnsOutcome};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    #[tokio::test]
    async fn small_cap_keeps_main_database_usable() {
        let dir = tempfile::tempdir().unwrap();
        // 1MB 上限:WAL 预留按上限缩放,主库预算不应被压到 1 页(否则任何写入都 SQLITE_FULL)。
        let path = dir.path().join("connect.db");
        let pool = crate::connect::store::open_connect_pool(&path, 1024 * 1024).await.unwrap();

        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size").fetch_one(&pool).await.unwrap();
        let max_pages: i64 =
            sqlx::query_scalar("PRAGMA max_page_count").fetch_one(&pool).await.unwrap();
        assert!(max_pages >= 256, "main database must keep at least 256 pages");
        assert!(max_pages as u64 * page_size as u64 >= 256 * 4096);

        // 至少能写入一页以上的数据(1 页上限下任何 INSERT 都会失败)。
        sqlx::query(
            "INSERT INTO conn_summaries (
                create_time, cpu_id, src_ip, dst_ip, src_port, dst_port, l4_proto, l3_proto,
                flow_id, trace_id, ifindex, last_report_time,
                total_ingress_bytes, total_egress_bytes, total_ingress_pkts, total_egress_pkts,
                status, create_time_ms, gress
            ) VALUES (1, 1, '10.0.0.1', '10.0.0.2', 1, 2, 6, 4, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }

    #[tokio::test]
    async fn max_page_count_is_applied_to_every_pooled_connection() {
        // 回归:max_page_count 是 per-connection 设置,必须通过 after_connect
        // 应用到池内所有连接,否则容量上限形同虚设(SQLITE_FULL 永不触发)。
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connect.db");
        let pool = crate::connect::store::open_connect_pool(&path, 1024 * 1024).await.unwrap();

        let expected_max_pages: i64 = {
            let page_size: i64 =
                sqlx::query_scalar("PRAGMA page_size").fetch_one(&pool).await.unwrap();
            let wal_reserve = (1024 * 1024 / 2).max(page_size as u64);
            let main_budget = (1024 * 1024 - wal_reserve).max(page_size as u64 * 256);
            (main_budget.div_ceil(page_size as u64)) as i64
        };
        let mut handles = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                let max_pages: i64 =
                    sqlx::query_scalar("PRAGMA max_page_count").fetch_one(&pool).await.unwrap();
                assert_eq!(
                    max_pages, expected_max_pages,
                    "every pooled connection must carry the cap"
                );
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        pool.close().await;
    }

    fn dns_metric_for_test(flow_id: u32, report_time: u64) -> DnsMetric {
        DnsMetric {
            flow_id,
            domain: "example.com".to_string(),
            query_type: "A".to_string(),
            response_code: "NOERROR".to_string(),
            status: DnsOutcome::Normal,
            report_time,
            duration_ms: 10,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            answers: Vec::new(),
        }
    }

    /// 回归:写事务失败后写锁必须已释放,后续写入立即成功(不残留 database is locked)。
    #[tokio::test]
    async fn failed_write_transaction_does_not_leak_write_lock() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::dns::store::open_dns_pool(&dir.path().join("dns.db"), 0).await.unwrap();

        // NOT NULL 约束失败触发事务错误路径。
        let failed = run_write_tx(&pool, (), |conn, _| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO dns_metrics (
                        flow_id, domain, query_type, response_code,
                        report_time, duration_ms, src_ip, answers, status
                    ) VALUES (NULL, 'x.com', 'A', 'NOERROR', 1, 1, '127.0.0.1', '[]', '\"normal\"')",
                )
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .await;
        assert!(failed.is_err(), "NOT NULL violation must fail the transaction");

        // 失败后写入应 <1s 成功,而非等满 busy_timeout 报 database is locked。
        let start = Instant::now();
        crate::dns::store::insert_dns_batch(&pool, &[dns_metric_for_test(1, 100_000)])
            .await
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "write lock must not be leaked after a failed write transaction"
        );

        pool.close().await;
    }
}
