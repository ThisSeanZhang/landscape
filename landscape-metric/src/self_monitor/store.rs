use std::path::Path;

use landscape_common::system::metric::self_monitor::memory::{
    MemHistoryQueryParams, MemHistoryResponse, MemMinuteRecord,
};
use landscape_common::utils::time::now_ms;
use sqlx::SqlitePool;

use crate::runtime::MS_PER_DAY;
use crate::sqlite::{db_path, ensure_dir, open_pool, run_write_tx};

/// 内存指标存储。行数小(每分钟每子系统 1 行),无容量控制,仅保留期清理。
#[derive(Clone)]
pub(crate) struct MemStore {
    pool: SqlitePool,
}

impl MemStore {
    pub(crate) async fn open(base_path: &Path) -> Result<Self, String> {
        ensure_dir(base_path)?;
        let path = db_path(base_path, "memory");
        let pool = open_pool(&path, "memory", 2, 0).await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS mem_1m (
                minute_ts INTEGER NOT NULL,
                subsystem TEXT NOT NULL,
                live_avg INTEGER NOT NULL,
                live_max INTEGER NOT NULL,
                alloc_delta INTEGER NOT NULL,
                free_delta INTEGER NOT NULL,
                PRIMARY KEY (minute_ts, subsystem)
            ) WITHOUT ROWID",
        )
        .execute(&pool)
        .await
        .map_err(|error| format!("failed to initialize memory sqlite schema: {error}"))?;
        tracing::info!(path = %path.display(), "persistent memory metric store ready");
        Ok(Self { pool })
    }

    /// 写入已完成分钟的行;同键重复写入时保留已存行,避免覆盖完整数据。
    pub(crate) async fn record_minute(&self, rows: &[MemMinuteRecord]) -> bool {
        if rows.is_empty() {
            return true;
        }
        match run_write_tx(&self.pool, rows, |conn, rows| {
            Box::pin(async move {
                for row in *rows {
                    sqlx::query(
                        "INSERT INTO mem_1m
                            (minute_ts, subsystem, live_avg, live_max, alloc_delta, free_delta)
                         VALUES (?, ?, ?, ?, ?, ?)
                         ON CONFLICT(minute_ts, subsystem) DO NOTHING",
                    )
                    .bind(row.minute_ts as i64)
                    .bind(&row.subsystem)
                    .bind(row.live_avg_bytes as i64)
                    .bind(row.live_max_bytes as i64)
                    .bind(row.alloc_delta_bytes as i64)
                    .bind(row.free_delta_bytes as i64)
                    .execute(&mut *conn)
                    .await?;
                }
                Ok(())
            })
        })
        .await
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!("memory metric write failed: {error}");
                false
            }
        }
    }

    pub(crate) async fn query_history(&self, params: &MemHistoryQueryParams) -> MemHistoryResponse {
        let (start, end) = normalized_range(params, now_ms());
        // `limit` 语义 = 时间轴上的分钟数上限(取最近 N 分钟),避免把某个
        // 子系统序列从中间截断导致下标错位。
        let limit = params.limit.unwrap_or(0) as i64;

        let mut timeline_sql = String::from(
            "SELECT DISTINCT minute_ts FROM mem_1m WHERE minute_ts >= ? AND minute_ts < ?",
        );
        if params.subsystem.is_some() {
            timeline_sql.push_str(" AND subsystem = ?");
        }
        timeline_sql.push_str(if limit > 0 {
            " ORDER BY minute_ts DESC LIMIT ?"
        } else {
            " ORDER BY minute_ts ASC"
        });

        let mut timeline_query =
            sqlx::query_as::<_, (i64,)>(&timeline_sql).bind(start as i64).bind(end as i64);
        if let Some(subsystem) = &params.subsystem {
            timeline_query = timeline_query.bind(subsystem);
        }
        if limit > 0 {
            timeline_query = timeline_query.bind(limit);
        }

        let mut timeline: Vec<u64> = match timeline_query.fetch_all(&self.pool).await {
            Ok(rows) => rows.into_iter().map(|(minute_ts,)| minute_ts.max(0) as u64).collect(),
            Err(error) => {
                tracing::warn!("memory metric timeline query failed: {error}");
                return MemHistoryResponse::default();
            }
        };
        if limit > 0 {
            timeline.reverse();
        }
        let Some(&cutoff) = timeline.first() else {
            return MemHistoryResponse::default();
        };

        let mut rows_sql = String::from(
            "SELECT minute_ts, subsystem, live_avg, live_max, alloc_delta, free_delta
             FROM mem_1m WHERE minute_ts >= ? AND minute_ts < ?",
        );
        if params.subsystem.is_some() {
            rows_sql.push_str(" AND subsystem = ?");
        }
        rows_sql.push_str(" ORDER BY minute_ts ASC, subsystem ASC");

        let mut rows_query = sqlx::query_as::<_, (i64, String, i64, i64, i64, i64)>(&rows_sql)
            .bind(cutoff as i64)
            .bind(end as i64);
        if let Some(subsystem) = &params.subsystem {
            rows_query = rows_query.bind(subsystem);
        }

        let records: Vec<MemMinuteRecord> = match rows_query.fetch_all(&self.pool).await {
            Ok(rows) => rows
                .into_iter()
                .map(|(minute_ts, subsystem, live_avg, live_max, alloc_delta, free_delta)| {
                    MemMinuteRecord {
                        minute_ts: minute_ts.max(0) as u64,
                        subsystem,
                        live_avg_bytes: live_avg.max(0) as u64,
                        live_max_bytes: live_max.max(0) as u64,
                        alloc_delta_bytes: alloc_delta.max(0) as u64,
                        free_delta_bytes: free_delta.max(0) as u64,
                    }
                })
                .collect(),
            Err(error) => {
                tracing::warn!("memory metric query failed: {error}");
                return MemHistoryResponse::default();
            }
        };

        MemHistoryResponse::from_rows(records, timeline)
    }

    pub(crate) async fn cleanup(&self, retention_days: u64) {
        let cutoff = now_ms().saturating_sub(retention_days.saturating_mul(MS_PER_DAY));
        match sqlx::query("DELETE FROM mem_1m WHERE minute_ts < ?")
            .bind(cutoff as i64)
            .execute(&self.pool)
            .await
        {
            Ok(result) => {
                let rows = result.rows_affected();
                if rows > 0 {
                    tracing::info!("memory metric cleanup removed {rows} rows");
                }
            }
            Err(error) => tracing::warn!("memory metric cleanup failed: {error}"),
        }
    }

    pub(crate) async fn close(&self) {
        self.pool.close().await;
    }
}

/// 查询区间归一:0/0 → 最近 24h;end=0 → 当前时间;倒置区间钳制为空。
fn normalized_range(params: &MemHistoryQueryParams, now_ms: u64) -> (u64, u64) {
    let end = if params.end_time == 0 { now_ms } else { params.end_time };
    let start =
        if params.start_time == 0 { end.saturating_sub(MS_PER_DAY) } else { params.start_time };
    (start.min(end), end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::metric::self_monitor::memory::{MinutePoint, PROCESS_SUBSYSTEM};

    #[test]
    fn normalized_range_defaults_and_clamps() {
        let now = 10_000_000_000;
        assert_eq!(
            normalized_range(&MemHistoryQueryParams::default(), now),
            (now - MS_PER_DAY, now)
        );
        assert_eq!(
            normalized_range(
                &MemHistoryQueryParams { start_time: 500, end_time: 0, ..Default::default() },
                now
            ),
            (500, now)
        );
        assert_eq!(
            normalized_range(
                &MemHistoryQueryParams {
                    start_time: 9_000,
                    end_time: 1_000,
                    ..Default::default()
                },
                now
            ),
            (1_000, 1_000)
        );
    }

    #[tokio::test]
    async fn memory_store_record_query_cleanup_roundtrip() {
        let temp = tempfile::tempdir().unwrap();
        let store = MemStore::open(temp.path()).await.unwrap();

        let rows = vec![
            MemMinuteRecord {
                minute_ts: 600_000,
                subsystem: "dns".to_string(),
                live_avg_bytes: 1_000,
                live_max_bytes: 1_200,
                alloc_delta_bytes: 500,
                free_delta_bytes: 400,
            },
            MemMinuteRecord {
                minute_ts: 600_000,
                subsystem: PROCESS_SUBSYSTEM.to_string(),
                live_avg_bytes: 9_000,
                live_max_bytes: 9_500,
                alloc_delta_bytes: 0,
                free_delta_bytes: 0,
            },
        ];
        assert!(store.record_minute(&rows).await);
        let replacement = MemMinuteRecord {
            minute_ts: 600_000,
            subsystem: "dns".to_string(),
            live_avg_bytes: 9_000,
            live_max_bytes: 9_500,
            alloc_delta_bytes: 800,
            free_delta_bytes: 700,
        };
        assert!(store.record_minute(&[replacement]).await);

        let queried = store
            .query_history(&MemHistoryQueryParams {
                start_time: 0,
                end_time: 1_000_000,
                subsystem: Some("dns".to_string()),
                limit: None,
            })
            .await;
        assert_eq!(queried.timestamps, vec![600_000]);
        assert_eq!(queried.series.len(), 1);
        assert_eq!(queried.series[0].subsystem, "dns");
        assert_eq!(queried.series[0].points, vec![MinutePoint([1_000, 1_200, 500, 400])]);

        store.cleanup(0).await;
        let queried = store
            .query_history(&MemHistoryQueryParams {
                start_time: 0,
                end_time: 0,
                ..Default::default()
            })
            .await;
        assert!(queried.timestamps.is_empty());
        assert!(queried.series.is_empty());

        store.close().await;
    }

    #[tokio::test]
    async fn memory_store_series_gap_fill_and_timeline_limit() {
        let temp = tempfile::tempdir().unwrap();
        let store = MemStore::open(temp.path()).await.unwrap();

        let row = |minute_ts: u64, subsystem: &str, live_avg: u64| MemMinuteRecord {
            minute_ts,
            subsystem: subsystem.to_string(),
            live_avg_bytes: live_avg,
            live_max_bytes: live_avg + 10,
            alloc_delta_bytes: 1,
            free_delta_bytes: 2,
        };
        // dns 连续两分钟;firewall 仅第一分钟(第二分钟缺行 → 补 0 对齐)。
        assert!(
            store
                .record_minute(&[
                    row(600_000, "dns", 100),
                    row(600_000, "firewall", 50),
                    row(660_000, "dns", 200),
                ])
                .await
        );

        let resp = store
            .query_history(&MemHistoryQueryParams {
                start_time: 0,
                end_time: 1_000_000,
                ..Default::default()
            })
            .await;
        assert_eq!(resp.timestamps, vec![600_000, 660_000]);
        assert_eq!(resp.series.len(), 2);
        let dns = resp.series.iter().find(|s| s.subsystem == "dns").unwrap();
        assert_eq!(dns.points, vec![MinutePoint([100, 110, 1, 2]), MinutePoint([200, 210, 1, 2])]);
        let fw = resp.series.iter().find(|s| s.subsystem == "firewall").unwrap();
        assert_eq!(fw.points, vec![MinutePoint([50, 60, 1, 2]), MinutePoint([0, 0, 0, 0])]);

        // limit = 时间轴分钟数上限:只保留最近 1 分钟,窗口内无数据的子系统不出现。
        let limited = store
            .query_history(&MemHistoryQueryParams {
                start_time: 0,
                end_time: 1_000_000,
                limit: Some(1),
                ..Default::default()
            })
            .await;
        assert_eq!(limited.timestamps, vec![660_000]);
        assert_eq!(limited.series.len(), 1);
        assert_eq!(limited.series[0].subsystem, "dns");
        assert_eq!(limited.series[0].points, vec![MinutePoint([200, 210, 1, 2])]);

        store.close().await;
    }
}
