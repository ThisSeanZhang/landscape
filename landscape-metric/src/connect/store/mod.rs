use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::error::DbError;
use landscape_common::system::config::ConnectMetricRuntimeConfig;
use landscape_common::system::metric::connect::{
    ConnectGlobalStats, ConnectHistoryQueryParams, ConnectHistoryResponse, ConnectKey,
    ConnectMetricPoint, IpHistoryStat, MetricResolution,
};
use landscape_common::utils::time::now_ms;
use sqlx::SqlitePool;
use tokio::task::JoinHandle;

use crate::connect::batch::{Batch, BucketKind};
use crate::connect::worker::ConnectMetricSink;
use crate::runtime::MS_PER_DAY;
use crate::sqlite::{
    CLEANUP_MAX_DELETE_ROWS, HOT_RECLAIM_MAX_DELETE_ROWS, checkpoint_and_compact, db_path,
    enforce_size_target, ensure_dir, open_pool, reclaim_space, write_batch_with_retry,
};

pub(crate) mod sqlite;

/// 全局统计缓存每日漂移校正间隔:超过该时长未重建则后台重建一次。
const GLOBAL_STATS_REBUILD_INTERVAL_SECS: u64 = 24 * 3600;

pub(crate) async fn open_connect_pool(path: &Path, max_bytes: u64) -> Result<SqlitePool, String> {
    let pool = open_pool(path, "connect", 4, max_bytes).await?;
    sqlite::initialize_schema(&pool).await.map_err(|error| {
        format!("failed to initialize connect sqlite schema at {}: {}", path.display(), error)
    })?;
    // 缓存与 summary 写入/删除在同一事务内更新,不会漂移;仅当缓存从未
    // 被写入过(新库)才需要全表重建,避免每次启动都全表扫描。
    let stats = sqlite::query_global_stats(&pool).await.map_err(|error| {
        format!("failed to read connect global stats cache at {}: {}", path.display(), error)
    })?;
    if stats.last_calculate_time == 0 {
        sqlite::rebuild_global_stats_cache(&pool).await.map_err(|error| {
            format!("failed to rebuild connect global stats cache at {}: {}", path.display(), error)
        })?;
    }
    Ok(pool)
}

/// Connect 持久化存储:聚合批次以单事务批量写入 sqlite,历史查询直接查库。
#[derive(Clone)]
pub(crate) struct ConnectStore {
    pool: SqlitePool,
    db_path: PathBuf,
    max_bytes: u64,
    rebuild_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl ConnectStore {
    pub(crate) async fn open(base_path: PathBuf, max_bytes: u64) -> Result<Self, String> {
        ensure_dir(&base_path)?;
        let db_path = db_path(&base_path, "connect");
        let pool = open_connect_pool(&db_path, max_bytes).await?;
        tracing::info!(path = %db_path.display(), "persistent connect metric store ready");
        Ok(Self {
            pool,
            db_path,
            max_bytes,
            rebuild_handle: Arc::new(Mutex::new(None)),
        })
    }

    /// 数据库满(SQLITE_FULL)时的热路径回收:删除少量最旧数据并压缩,
    /// 为一次写入重试腾出 freelist 空间。
    ///
    /// 注意:此处以 `rebuild_cache=false` 直接删除行,**不更新
    /// conn_global_stats_cache**;误差窗口 ≤ 下一轮 cleanup(默认 5 分钟)。
    async fn reclaim(&self) -> bool {
        reclaim_space("connect", &self.pool, self.max_bytes, || {
            sqlite::enforce_database_size(&self.pool, None, HOT_RECLAIM_MAX_DELETE_ROWS, false)
        })
        .await
    }

    async fn maybe_rebuild_global_stats(&self) {
        // 回收已结束的后台任务。失败或 panic 后下一轮允许重试。
        let finished_handle = {
            let mut guard =
                self.rebuild_handle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.as_ref().map(|handle| handle.is_finished()).unwrap_or(false) {
                guard.take()
            } else {
                None
            }
        };
        if let Some(handle) = finished_handle {
            let _ = handle.await;
        }

        // 每日漂移校正:缓存超过 24h 未重建时,后台异步全量重建;同一时刻至多一个重建任务。
        match sqlite::global_stats_stale(&self.pool, GLOBAL_STATS_REBUILD_INTERVAL_SECS).await {
            Ok(true) => {
                let mut guard =
                    self.rebuild_handle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.is_none() {
                    tracing::info!(
                        "phase=persistent_connect.global_stats_rebuild starting daily drift correction rebuild"
                    );
                    let rebuild_pool = self.pool.clone();
                    *guard = Some(spawn_task(task_label::task::METRIC_STATS_REBUILD, async move {
                        if let Err(error) = sqlite::rebuild_global_stats_cache(&rebuild_pool).await
                        {
                            tracing::error!(
                                "failed to rebuild persistent connect global stats cache: {}",
                                error
                            );
                        }
                    }));
                }
            }
            Ok(false) => {}
            Err(error) => {
                tracing::error!(
                    "failed to check persistent connect global stats cache staleness: {}",
                    error
                );
            }
        }
    }
}

#[async_trait::async_trait]
impl ConnectMetricSink for ConnectStore {
    async fn apply_connect_batch(&self, batch: &Batch) -> bool {
        if batch.is_empty() {
            return true;
        }
        write_batch_with_retry(
            "connect",
            || sqlite::apply_connect_batch(&self.pool, batch),
            || self.reclaim(),
        )
        .await
    }

    async fn cleanup_connect(&self, config: &ConnectMetricRuntimeConfig) {
        let now_ms = now_ms();

        let summary_cutoff =
            now_ms.saturating_sub(config.summary_retention_days.saturating_mul(MS_PER_DAY));
        if let Err(error) = sqlite::cleanup_old_summaries(&self.pool, summary_cutoff).await {
            tracing::error!("failed to cleanup persistent conn_summaries: {}", error);
        }

        if let Err(error) =
            sqlite::enforce_summary_max_rows(&self.pool, config.summary_max_rows).await
        {
            tracing::error!("failed to enforce persistent conn_summaries max rows: {}", error);
        }

        let cutoffs = [
            (
                BucketKind::Minute,
                now_ms.saturating_sub(config.retention_1m_days.saturating_mul(MS_PER_DAY)),
            ),
            (
                BucketKind::Hour,
                now_ms.saturating_sub(config.retention_1h_days.saturating_mul(MS_PER_DAY)),
            ),
            (
                BucketKind::Day,
                now_ms.saturating_sub(config.retention_1d_days.saturating_mul(MS_PER_DAY)),
            ),
        ];
        if let Err(error) = sqlite::cleanup_old_buckets(
            &self.pool,
            cutoffs,
            config.store.cleanup_time_budget_ms,
            config.store.cleanup_slice_window_secs,
        )
        .await
        {
            tracing::error!("failed to cleanup persistent connect buckets: {}", error);
        }

        enforce_size_target("connect", &self.pool, &self.db_path, self.max_bytes, |target| {
            sqlite::enforce_database_size(&self.pool, Some(target), CLEANUP_MAX_DELETE_ROWS, true)
        })
        .await;

        if let Err(error) = checkpoint_and_compact(&self.pool).await {
            tracing::warn!("failed to compact connect sqlite: {}", error);
        }

        self.maybe_rebuild_global_stats().await;
    }

    async fn query_metric_by_key(
        &self,
        key: ConnectKey,
        resolution: MetricResolution,
    ) -> Result<Vec<ConnectMetricPoint>, DbError> {
        sqlite::query_metric_by_key(&self.pool, &key, resolution).await.map_err(|error| {
            DbError::Internal(format!("failed to query persistent connect metrics by key: {error}"))
        })
    }

    async fn history_summaries_complex(
        &self,
        params: ConnectHistoryQueryParams,
    ) -> Result<ConnectHistoryResponse, DbError> {
        sqlite::query_historical_summaries_complex(&self.pool, params).await.map_err(|error| {
            DbError::Internal(format!(
                "failed to query persistent connect history summaries: {error}"
            ))
        })
    }

    async fn history_src_ip_stats(
        &self,
        params: ConnectHistoryQueryParams,
    ) -> Result<Vec<IpHistoryStat>, DbError> {
        sqlite::query_connection_ip_history(&self.pool, params, true).await.map_err(|error| {
            DbError::Internal(format!("failed to query persistent connect src ip history: {error}"))
        })
    }

    async fn history_dst_ip_stats(
        &self,
        params: ConnectHistoryQueryParams,
    ) -> Result<Vec<IpHistoryStat>, DbError> {
        sqlite::query_connection_ip_history(&self.pool, params, false).await.map_err(|error| {
            DbError::Internal(format!("failed to query persistent connect dst ip history: {error}"))
        })
    }

    async fn get_global_stats(&self, force_refresh: bool) -> Result<ConnectGlobalStats, DbError> {
        if force_refresh {
            sqlite::rebuild_global_stats_cache(&self.pool).await.map_err(|error| {
                DbError::Internal(format!(
                    "failed to rebuild persistent connect global stats cache: {}",
                    error
                ))
            })
        } else {
            sqlite::query_global_stats(&self.pool).await.map_err(|error| {
                DbError::Internal(format!(
                    "failed to query persistent connect global stats cache: {}",
                    error
                ))
            })
        }
    }

    async fn close(&self) {
        let handle =
            self.rebuild_handle.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::config::{ConnectMetricConfig, RuntimeConfigSource};
    use landscape_common::system::metric::connect::{ConnectMetric, ConnectStatusType};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn test_config() -> ConnectMetricRuntimeConfig {
        ConnectMetricConfig::default().build_runtime()
    }

    fn test_metric(
        create_time: u64,
        cpu_id: u32,
        report_time: u64,
        ingress_bytes: u64,
    ) -> ConnectMetric {
        ConnectMetric::from_domain(
            create_time,
            cpu_id,
            report_time,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
            10_000 + cpu_id as u16,
            20_000 + cpu_id as u16,
            cpu_id as u8,
            cpu_id as u8,
            cpu_id + 10,
            ingress_bytes,
            ingress_bytes / 10,
            ingress_bytes * 2,
            ingress_bytes / 5,
            ConnectStatusType::Active,
        )
    }

    /// cleanup_connect 应检测到 global stats 缓存过期并后台重建,
    /// 重建结果必须与 conn_summaries 全表聚合一致(含绕过缓存的直接 SQL 写入)。
    #[tokio::test]
    async fn cleanup_connect_rebuilds_stale_global_stats_cache() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConnectStore::open(temp.path().to_path_buf(), test_config().store.max_bytes)
            .await
            .unwrap();
        let pool = store.pool.clone();
        let now_ms = now_ms();

        // 1. 经 sink 写入一条 summary(缓存同步更新)。
        let mut batch = Batch::default();
        batch.push_summary(test_metric(1_000, 1, now_ms - 2_000, 100));
        assert!(store.apply_connect_batch(&batch).await);

        // 2. 直接 SQL 再插入一条 summary(绕过缓存,制造漂移)。
        sqlx::query(
            "INSERT INTO conn_summaries (
                create_time, cpu_id, src_ip, dst_ip, src_port, dst_port, l4_proto, l3_proto,
                flow_id, trace_id, ifindex, last_report_time,
                total_ingress_bytes, total_egress_bytes, total_ingress_pkts, total_egress_pkts,
                status, create_time_ms, gress
            ) VALUES (2_000, 2, '10.0.0.2', '10.0.1.2', 30_000, 40_000, 6, 4, 2, 2, 12,
                ?1, 300, 600, 30, 60, 2, 2_000, 0)",
        )
        .bind(now_ms as i64)
        .execute(&pool)
        .await
        .unwrap();

        // 3. 缓存标记为从未计算(0),强制 cleanup 判定过期。
        sqlx::query(
            "UPDATE conn_global_stats_cache
             SET last_calculate_time = 0, total_connect_count = 0, total_ingress_bytes = 0",
        )
        .execute(&pool)
        .await
        .unwrap();

        // 4. cleanup_connect 应触发后台重建。
        store.cleanup_connect(&test_config()).await;

        // 5. 轮询等待重建完成,断言缓存与全表聚合一致。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let stats = loop {
            let stats = store.get_global_stats(false).await.unwrap();
            if stats.total_connect_count >= 2 {
                break stats;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for global stats rebuild"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(stats.total_connect_count, 2);
        assert_eq!(stats.total_ingress_bytes, 400);
        assert_eq!(stats.total_egress_bytes, 800);
        assert!(stats.last_calculate_time > 0, "rebuild must refresh last_calculate_time");

        // 6. 重建后的缓存不再判为过期,后续 cleanup 不重复触发(句柄回收路径无 panic)。
        store.cleanup_connect(&test_config()).await;
        let stats = store.get_global_stats(false).await.unwrap();
        assert_eq!(stats.total_connect_count, 2);
        assert_eq!(stats.total_ingress_bytes, 400);

        store.close().await;
    }

    /// 数据库满(SQLITE_FULL)时,写入路径应触发热回收(删最旧 + 压缩)并重试成功,
    /// 而不是持续丢批直到下一轮 cleanup 腾出空间。
    #[tokio::test]
    async fn sqlite_full_triggers_hot_reclaim_and_retry_succeeds() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = test_config();
        config.store.max_bytes = 1024 * 1024;
        let store =
            ConnectStore::open(temp.path().to_path_buf(), config.store.max_bytes).await.unwrap();

        // 写入量远超 1MB 上限:中途必然触达 max_page_count 而 SQLITE_FULL,
        // 每次 apply 都必须经"热回收 + 重试一次"成功返回 true。
        let mut total_written = 0u64;
        for round in 0..60u32 {
            let mut batch = Batch::default();
            for i in 0..300u32 {
                let create_time = round as u64 * 10_000 + i as u64;
                batch.push_summary(test_metric(create_time, 1, create_time, 100));
            }
            assert!(
                store.apply_connect_batch(&batch).await,
                "round {round} must be written via hot reclaim"
            );
            total_written += batch.summary_metrics.len() as u64;
        }

        // 容量强制确实发生过删除:库内行数少于累计写入量,且非空。
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conn_summaries")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert!(count > 0, "database must not be fully emptied");
        assert!(
            (count as u64) < total_written,
            "hot reclaim must have deleted oldest rows (count={count}, written={total_written})"
        );

        store.close().await;
    }
}
