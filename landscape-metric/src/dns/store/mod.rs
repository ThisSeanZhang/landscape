use std::path::{Path, PathBuf};

use landscape_common::system::config::DnsMetricRuntimeConfig;
use landscape_common::system::metric::dns::{
    DnsHistoryQueryParams, DnsHistoryResponse, DnsSummaryQueryParams, DnsSummaryResponse,
};
use landscape_common::utils::time::now_ms;
use sqlx::SqlitePool;

use crate::dns::bucket::DnsSummaryParts;
use crate::dns::worker::{DnsMetricSink, DnsWriteBatch};
use crate::runtime::MS_PER_DAY;
use crate::sqlite::{
    CLEANUP_MAX_DELETE_ROWS, HOT_RECLAIM_MAX_DELETE_ROWS, checkpoint_and_compact, db_path,
    enforce_size_target, ensure_dir, open_pool, reclaim_space, write_batch_with_retry,
};

pub(crate) mod sqlite;

#[cfg(test)]
pub(crate) use sqlite::insert_dns_batch;

pub(crate) async fn open_dns_pool(path: &Path, max_bytes: u64) -> Result<SqlitePool, String> {
    let pool = open_pool(path, "dns", 4, max_bytes).await?;
    sqlite::initialize_schema(&pool).await.map_err(|error| {
        format!("failed to initialize dns sqlite schema at {}: {}", path.display(), error)
    })?;
    Ok(pool)
}

/// DNS 持久化存储:原始明细与 1m 桶行以单事务批量写入 sqlite,历史查询直接查库。
#[derive(Clone)]
pub(crate) struct DnsStore {
    pool: SqlitePool,
    db_path: PathBuf,
    max_bytes: u64,
}

impl DnsStore {
    pub(crate) async fn open(base_path: PathBuf, max_bytes: u64) -> Result<Self, String> {
        ensure_dir(&base_path)?;
        let db_path = db_path(&base_path, "dns");
        let pool = open_dns_pool(&db_path, max_bytes).await?;
        tracing::info!(path = %db_path.display(), "persistent dns metric store ready");
        Ok(Self { pool, db_path, max_bytes })
    }

    async fn reclaim(&self) -> bool {
        reclaim_space("dns", &self.pool, self.max_bytes, || {
            sqlite::enforce_database_size(&self.pool, None, HOT_RECLAIM_MAX_DELETE_ROWS)
        })
        .await
    }
}

#[async_trait::async_trait]
impl DnsMetricSink for DnsStore {
    async fn apply_dns_batch(&self, batch: DnsWriteBatch) -> bool {
        if batch.metrics.is_empty() {
            return true;
        }
        write_batch_with_retry(
            "dns",
            || sqlite::write_dns_batch(&self.pool, &batch),
            || self.reclaim(),
        )
        .await
    }

    async fn cleanup_dns(&self, config: &DnsMetricRuntimeConfig) {
        let cutoff = now_ms().saturating_sub(config.retention_days.saturating_mul(MS_PER_DAY));
        match sqlite::cleanup_old_dns(
            &self.pool,
            cutoff,
            config.store.cleanup_time_budget_ms,
            config.store.cleanup_slice_window_secs,
        )
        .await
        {
            Ok(deleted) => tracing::debug!("phase=persistent_dns.cleanup deleted_rows={deleted}"),
            Err(error) => tracing::error!("failed to cleanup persistent dns metrics: {error}"),
        }

        let bucket_cutoff =
            now_ms().saturating_sub(config.retention_1m_days.saturating_mul(MS_PER_DAY));
        if let Err(error) = sqlite::cleanup_old_dns_buckets(
            &self.pool,
            bucket_cutoff,
            config.store.cleanup_time_budget_ms,
            config.store.cleanup_slice_window_secs,
        )
        .await
        {
            tracing::error!("failed to cleanup persistent dns metric buckets: {error}");
        }

        enforce_size_target("dns", &self.pool, &self.db_path, self.max_bytes, |target| {
            sqlite::enforce_database_size(&self.pool, Some(target), CLEANUP_MAX_DELETE_ROWS)
        })
        .await;

        if let Err(error) = checkpoint_and_compact(&self.pool).await {
            tracing::warn!("failed to compact dns sqlite: {error}");
        }
    }

    async fn query_dns_history(&self, params: DnsHistoryQueryParams) -> DnsHistoryResponse {
        match sqlite::query_dns_history(&self.pool, params).await {
            Ok(response) => response,
            Err(error) => {
                tracing::error!("failed to query persistent dns history: {error}");
                DnsHistoryResponse::default()
            }
        }
    }

    async fn get_dns_summary(&self, params: DnsSummaryQueryParams) -> DnsSummaryResponse {
        match sqlite::query_dns_summary(&self.pool, params).await {
            Ok(response) => response,
            Err(error) => {
                tracing::error!("failed to query persistent dns summary: {error}");
                DnsSummaryResponse::default()
            }
        }
    }

    async fn get_dns_summary_parts(
        &self,
        start_ms: u64,
        end_ms: u64,
        flow_id: Option<u32>,
    ) -> DnsSummaryParts {
        match sqlite::query_dns_summary_parts(&self.pool, start_ms, end_ms, flow_id).await {
            Ok(parts) => parts,
            Err(error) => {
                tracing::error!("failed to query persistent dns summary parts: {error}");
                DnsSummaryParts::default()
            }
        }
    }

    async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::metric::dns::{DnsMetric, DnsOutcome};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    fn dns_test_metric(flow_id: u32, report_time: u64) -> DnsMetric {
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

    /// 写锁被占用超过 busy_timeout 时,写入应有限重试并在锁释放后成功,而非丢批。
    #[tokio::test]
    async fn busy_write_lock_recovers_via_retry() {
        let temp = tempfile::tempdir().unwrap();
        let store = DnsStore::open(
            temp.path().to_path_buf(),
            landscape_common::DEFAULT_DNS_METRIC_DB_MAX_BYTES,
        )
        .await
        .unwrap();

        // 占住写锁 ~5.3s(超过一次 busy_timeout),由后台任务释放。
        let mut holder = store.pool.acquire().await.unwrap();
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *holder).await.unwrap();
        sqlx::query(
            "INSERT INTO dns_metrics (
                flow_id, domain, query_type, response_code,
                report_time, duration_ms, src_ip, answers, status
            ) VALUES (1, 'hold.com', 'A', 'NOERROR', 1, 1, '127.0.0.1', '[]', '\"normal\"')",
        )
        .execute(&mut *holder)
        .await
        .unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5_300)).await;
            sqlx::query("COMMIT").execute(&mut *holder).await.unwrap();
        });

        let metrics = vec![dns_test_metric(2, 2_000)];
        assert!(
            store.apply_dns_batch(DnsWriteBatch::new(metrics)).await,
            "batch must be written via busy retry once the lock is released"
        );

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dns_metrics")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(count, 2, "both the held row and the retried batch row persisted");

        store.close().await;
    }

    /// 端到端回归(真实磁盘满):tmpfs 小挂载点写满后写入报 SQLITE_FULL,
    /// 释放空间后须立即恢复(无写锁泄漏)。需 root;环境不支持时自动跳过。
    #[tokio::test]
    async fn full_disk_recovers_without_lock_leak() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let mount_point = dir.path().join("fullfs");
        std::fs::create_dir_all(&mount_point).unwrap();
        let mounted = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "-o", "size=8M", "tmpfs"])
            .arg(&mount_point)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !mounted {
            tracing::warn!("skipping full-disk test: tmpfs mount unavailable (root required)");
            return;
        }

        let store = DnsStore::open(
            mount_point.to_path_buf(),
            landscape_common::DEFAULT_DNS_METRIC_DB_MAX_BYTES,
        )
        .await
        .unwrap();

        // 填满 tmpfs,此后 WAL 无法增长。
        let junk_path = mount_point.join("junk.bin");
        let mut junk = std::fs::File::create(&junk_path).unwrap();
        let chunk = [0u8; 64 * 1024];
        while junk.write_all(&chunk).is_ok() {}

        let metrics = vec![dns_test_metric(1, 100_000)];
        let error = sqlite::insert_dns_batch(&store.pool, &metrics).await.unwrap_err();
        assert!(
            crate::sqlite::is_sqlite_full(&error),
            "full disk must surface as SQLITE_FULL, got: {error}"
        );

        // 先关闭再删除:tmpfs 上删除仍打开的文件不释放空间。
        drop(junk);
        std::fs::remove_file(&junk_path).unwrap();

        let start = Instant::now();
        assert!(
            store.apply_dns_batch(DnsWriteBatch::new(metrics)).await,
            "write must recover once disk space is freed"
        );
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "write lock must not be leaked by the failed full-disk transactions"
        );

        store.close().await;
        let _ = std::process::Command::new("umount").arg(&mount_point).status();
    }
}
