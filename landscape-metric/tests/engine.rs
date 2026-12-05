use std::path::PathBuf;

use landscape_common::system::config::{
    ConnectMetricRuntimeConfig, DnsMetricRuntimeConfig, MetricStoreBackend,
};
#[cfg(feature = "metric-persistent")]
use landscape_common::system::metric::connect::ConnectHistoryQueryParams;
use landscape_common::system::metric::connect::{ConnectKey, MetricResolution};
#[cfg(feature = "metric-persistent")]
use landscape_common::system::metric::dns::{DnsHistoryQueryParams, DnsSummaryQueryParams};
use landscape_common::utils::time::now_ms;
use landscape_metric::{ConnectMetricEngine, DnsMetricEngine};

use landscape_common::system::metric::connect::{ConnectMetric, ConnectStatusType};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use landscape_common::system::config::{ConnectMetricConfig, DnsMetricConfig, RuntimeConfigSource};
fn connect_config(backend: MetricStoreBackend) -> ConnectMetricRuntimeConfig {
    let mut config = ConnectMetricConfig::default().build_runtime();
    config.store.backend = backend;
    config.write_batch_size = 2;
    config.store.write_flush_interval_secs = 1;
    config.store.cleanup_interval_secs = 3600;
    config
}
fn dns_config(backend: MetricStoreBackend) -> DnsMetricRuntimeConfig {
    let mut config = DnsMetricConfig::default().build_runtime();
    config.store.backend = backend;
    config.store.write_flush_interval_secs = 1;
    config.store.cleanup_interval_secs = 3600;
    config
}

fn connect_metric(
    cpu_id: u32,
    create_time_ms: u64,
    report_time: u64,
    ingress_bytes: u64,
) -> ConnectMetric {
    ConnectMetric::from_domain(
        create_time_ms,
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

#[tokio::test]
async fn memory_engine_serves_realtime_queries() {
    let engine =
        ConnectMetricEngine::new(PathBuf::new(), connect_config(MetricStoreBackend::Memory))
            .await
            .unwrap();
    let tx = engine.get_connect_msg_channel().unwrap();
    let now_ms = now_ms();

    tx.send(connect_metric(1, now_ms - 3_000, now_ms - 2_000, 100)).await.unwrap();
    tx.send(connect_metric(2, now_ms - 2_000, now_ms - 1_000, 200)).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let infos = engine.connect_infos().await;
        if infos.len() == 2 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for active flows");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let infos = engine.connect_infos().await;
    assert_eq!(infos[0].key.cpu_id, 2, "sorted by recency");
    assert!(infos[0].ingress_bps > 0);

    let ip_stats = engine.get_realtime_ip_stats(true).await;
    assert_eq!(ip_stats.len(), 1);
    assert_eq!(ip_stats[0].stats.active_conns, 2);

    let iface_stats = engine.get_realtime_iface_stats().await;
    assert_eq!(iface_stats.len(), 2);
    assert!(iface_stats.iter().all(|s| s.stats.active_conns == 1));

    // 内存模式历史查询返回空(即使用真实存在于 flow cache 的 key)。
    let points = engine
        .query_metric_by_key(
            ConnectKey {
                create_time: (now_ms - 3_000) * 1_000_000,
                cpu_id: 1,
            },
            MetricResolution::Minute,
        )
        .await
        .unwrap();
    assert!(points.is_empty());
    let stats = engine.get_global_stats(false).await.unwrap();
    assert_eq!(stats.total_connect_count, 0);

    engine.shutdown().await;
}

#[tokio::test]
async fn memory_engine_second_resolution_served_from_ring() {
    let engine =
        ConnectMetricEngine::new(PathBuf::new(), connect_config(MetricStoreBackend::Memory))
            .await
            .unwrap();
    let tx = engine.get_connect_msg_channel().unwrap();
    let now_ms = now_ms();
    let key = ConnectKey { create_time: 1_000 * 1_000_000, cpu_id: 1 };

    tx.send(connect_metric(1, 1_000, now_ms - 4_000, 100)).await.unwrap();
    tx.send(connect_metric(1, 1_000, now_ms - 3_000, 200)).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let points =
            engine.query_metric_by_key(key.clone(), MetricResolution::Second).await.unwrap();
        if points.len() == 2 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for ring points");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let points = engine.query_metric_by_key(key, MetricResolution::Second).await.unwrap();
    assert_eq!(points.last().unwrap().ingress_bytes, 200);

    engine.shutdown().await;
}

#[tokio::test]
async fn off_mode_exposes_no_channels() {
    let connect = ConnectMetricEngine::off();
    let dns = DnsMetricEngine::off();
    assert!(connect.get_connect_msg_channel().is_none());
    assert!(dns.get_dns_msg_channel().is_none());
    assert!(connect.connect_infos().await.is_empty());
    connect.shutdown().await;
    dns.shutdown().await;
}

#[cfg(feature = "metric-persistent")]
mod persistent {
    use super::*;
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RecordType;
    use landscape_common::system::metric::dns::{DnsMetricEvent, DnsOutcome};
    use std::sync::Arc;

    const DNS_RECENT_WINDOW_SECS: u64 = 5 * 60;

    fn minute_start(ts: u64) -> u64 {
        ts / 60_000 * 60_000
    }

    fn dns_metric(report_time: u64) -> DnsMetricEvent {
        DnsMetricEvent {
            flow_id: 1,
            domain: Arc::from("example.com"),
            query_type: RecordType::A,
            response_code: ResponseCode::NoError,
            status: DnsOutcome::Normal,
            report_time,
            duration_ms: 12,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            answers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn closing_across_midnight_preserves_both_snapshots_at_every_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let config = connect_config(MetricStoreBackend::Sqlite);
        let engine = ConnectMetricEngine::new(dir.path().into(), config.clone()).await.unwrap();
        let tx = engine.get_connect_msg_channel().unwrap();
        let day = 86_400_000;
        let midnight = now_ms() / day * day;
        let active = connect_metric(1, midnight - 5_000, midnight - 2_000, 100);
        let key = active.key();
        let mut closed = connect_metric(1, midnight - 5_000, midnight + 1_000, 160);
        closed.status = ConnectStatusType::Disabled.into();
        tx.send(active).await.unwrap();
        tx.send(closed).await.unwrap();
        engine.shutdown().await;
        assert_eq!(engine.writer_stats(), (0, 0));

        let reader = ConnectMetricEngine::new(dir.path().into(), config).await.unwrap();
        for (resolution, span) in [
            (MetricResolution::Minute, 60_000),
            (MetricResolution::Hour, 3_600_000),
            (MetricResolution::Day, day),
        ] {
            let points = reader.query_metric_by_key(key.clone(), resolution).await.unwrap();
            let samples: Vec<_> =
                points.into_iter().map(|p| (p.report_time, p.ingress_bytes, p.status)).collect();
            assert_eq!(
                samples,
                [
                    (midnight - span, 100, ConnectStatusType::Active),
                    (midnight, 160, ConnectStatusType::Disabled)
                ]
            );
        }
        reader.shutdown().await;
        // A closed database must surface a read error instead of an empty result.
        assert!(reader.history_summaries_complex(Default::default()).await.is_err());
        assert!(reader.history_src_ip_stats(Default::default()).await.is_err());
        assert!(reader.history_dst_ip_stats(Default::default()).await.is_err());
        assert!(reader.query_metric_by_key(key, MetricResolution::Minute).await.is_err());
    }

    #[tokio::test]
    async fn connect_pipeline_writes_summaries_buckets_and_global_stats() {
        let temp = tempfile::tempdir().unwrap();
        let engine = ConnectMetricEngine::new(
            temp.path().to_path_buf(),
            connect_config(MetricStoreBackend::Sqlite),
        )
        .await
        .unwrap();
        let tx = engine.get_connect_msg_channel().unwrap();
        let now_ms = now_ms();
        // 对齐到整分钟,避免两条 report_time 跨分钟边界落入不同 1m 桶导致断言 flaky。
        let minute_start = now_ms / 60_000 * 60_000;

        let mut active = connect_metric(1, 1_000, minute_start - 2_000, 100);
        active.status = ConnectStatusType::Active.into();
        tx.send(active).await.unwrap();
        let mut closed = connect_metric(1, 1_000, minute_start - 1_000, 200);
        closed.status = ConnectStatusType::Disabled.into();
        tx.send(closed).await.unwrap();

        let key = ConnectKey { create_time: 1_000 * 1_000_000, cpu_id: 1 };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let stats = loop {
            let stats = engine.get_global_stats(false).await.unwrap();
            if stats.total_connect_count >= 1 {
                break stats;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for summary persist"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(stats.total_connect_count, 1);
        assert_eq!(stats.total_ingress_bytes, 200);
        assert_eq!(stats.total_egress_bytes, 400);

        let points =
            engine.query_metric_by_key(key.clone(), MetricResolution::Minute).await.unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].ingress_bytes, 200);

        let history = engine
            .history_summaries_complex(ConnectHistoryQueryParams {
                limit: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(history.items.len(), 1);
        assert_eq!(history.items[0].key, key);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn dns_pipeline_updates_window_and_persists_to_sqlite() {
        let temp = tempfile::tempdir().unwrap();
        let engine =
            DnsMetricEngine::new(temp.path().to_path_buf(), dns_config(MetricStoreBackend::Sqlite))
                .await
                .unwrap();
        let tx = engine.get_dns_msg_channel().unwrap();
        let now_ms = now_ms();

        tx.send(dns_metric(now_ms - 1_000)).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let summary = loop {
            let summary =
                engine.get_dns_lightweight_summary(DnsSummaryQueryParams::default()).await;
            if summary.total_queries >= 1 {
                break summary;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for dns window ingest"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(summary.total_queries, 1);
        assert_eq!(summary.total_v4, 1);
        assert_eq!(summary.avg_duration_ms, 12.0);

        let history = loop {
            let response = engine
                .query_dns_history(DnsHistoryQueryParams { limit: Some(10), ..Default::default() })
                .await;
            if response.total >= 1 {
                break response;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for dns persist");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(history.items.len(), 1);
        assert_eq!(history.items[0].domain, "example.com");

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn data_survives_engine_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().to_path_buf();
        let now_ms = now_ms();

        let engine =
            ConnectMetricEngine::new(path.clone(), connect_config(MetricStoreBackend::Sqlite))
                .await
                .unwrap();
        let tx = engine.get_connect_msg_channel().unwrap();
        let mut closed = connect_metric(1, 1_000, now_ms - 1_000, 200);
        closed.status = ConnectStatusType::Disabled.into();
        tx.send(closed).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let stats = engine.get_global_stats(false).await.unwrap();
            if stats.total_connect_count >= 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for summary persist"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        engine.shutdown().await;
        drop(engine);

        let restarted = ConnectMetricEngine::new(path, connect_config(MetricStoreBackend::Sqlite))
            .await
            .unwrap();
        let stats = restarted.get_global_stats(false).await.unwrap();
        assert_eq!(stats.total_connect_count, 1);
        assert_eq!(stats.total_ingress_bytes, 200);

        let history = restarted
            .history_summaries_complex(ConnectHistoryQueryParams {
                limit: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(history.items.len(), 1);
        assert_eq!(history.items[0].total_ingress_bytes, 200);
        restarted.shutdown().await;
    }

    #[tokio::test]
    async fn dns_recent_window_agrees_with_sql_fallback_including_boundary_minute() {
        let temp = tempfile::tempdir().unwrap();
        let engine =
            DnsMetricEngine::new(temp.path().to_path_buf(), dns_config(MetricStoreBackend::Sqlite))
                .await
                .unwrap();
        let tx = engine.get_dns_msg_channel().unwrap();
        let now_ms = now_ms();
        let window_start = minute_start(now_ms.saturating_sub(DNS_RECENT_WINDOW_SECS * 1000));

        // 边界区记录:report_time 早于 cutoff(now-5min)、但分钟桶恰落在窗口下界,
        // 内存窗口会保留它,SQL 回退也不会漏,两条路径结果一致。
        tx.send(dns_metric(window_start + 1)).await.unwrap();
        tx.send(dns_metric(now_ms - 60_000)).await.unwrap();
        tx.send(dns_metric(now_ms - 1_000)).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let sql = engine
                .get_dns_lightweight_summary(DnsSummaryQueryParams {
                    flow_id: Some(1),
                    ..Default::default()
                })
                .await;
            if sql.total_queries >= 3 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for dns persist");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 同一区间:默认参数走内存窗口,flow_id 强制走 SQL 回退。
        let memory_summary =
            engine.get_dns_lightweight_summary(DnsSummaryQueryParams::default()).await;
        let sql_summary = engine
            .get_dns_lightweight_summary(DnsSummaryQueryParams {
                flow_id: Some(1),
                ..Default::default()
            })
            .await;
        assert_eq!(memory_summary.total_queries, 3);
        assert_eq!(memory_summary.total_queries, sql_summary.total_queries);
        assert_eq!(
            memory_summary.total_effective_queries, sql_summary.total_effective_queries,
            "memory window and SQL fallback must agree on the window range"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_finalizes_active_flows_and_flushes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().to_path_buf();
        let now_ms = now_ms();

        let engine =
            ConnectMetricEngine::new(path.clone(), connect_config(MetricStoreBackend::Sqlite))
                .await
                .unwrap();
        let tx = engine.get_connect_msg_channel().unwrap();
        let mut active = connect_metric(1, 1_000, now_ms - 1_000, 200);
        active.status = ConnectStatusType::Active.into();
        tx.send(active).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !engine.connect_infos().await.is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for active flow ingest"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        engine.shutdown().await;
        drop(engine);

        let restarted = ConnectMetricEngine::new(path, connect_config(MetricStoreBackend::Sqlite))
            .await
            .unwrap();
        let stats = restarted.get_global_stats(false).await.unwrap();
        assert_eq!(
            stats.total_connect_count, 1,
            "shutdown must finalize active flows into summaries"
        );
        assert_eq!(stats.total_ingress_bytes, 200);
        restarted.shutdown().await;
    }

    #[tokio::test]
    async fn dns_summary_served_from_buckets_after_restart() {
        // 仪表盘状态卡(get_dns_summary)直查 DB 桶:重启后仍可读重启前的数据;
        // 首页卡片(get_dns_lightweight_summary)只读内存窗口:重启后为空返回 0,
        // 新流量进入窗口后恢复。两条数据路径相互独立。
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().to_path_buf();
        let now_ms = now_ms();

        let engine = DnsMetricEngine::new(path.clone(), dns_config(MetricStoreBackend::Sqlite))
            .await
            .unwrap();
        let tx = engine.get_dns_msg_channel().unwrap();
        tx.send(dns_metric(now_ms - 1_000)).await.unwrap();

        // 等原始行落库(writer 同批构建桶行,桶随原始行一起持久化)。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let history = engine
                .query_dns_history(DnsHistoryQueryParams { limit: Some(10), ..Default::default() })
                .await;
            if history.total >= 1 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for dns persist");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        engine.shutdown().await;
        drop(engine);

        // 重启后:仪表盘状态卡从 DB 桶读到重启前的数据(桶在 DB,与窗口无关)。
        let restarted =
            DnsMetricEngine::new(path, dns_config(MetricStoreBackend::Sqlite)).await.unwrap();
        let summary = restarted.get_dns_summary(DnsSummaryQueryParams::default()).await;
        assert_eq!(
            summary.total_queries, 1,
            "dashboard summary served from persisted buckets after restart"
        );

        // 首页卡片只读内存窗口:重启后窗口为空 → 0。
        let lightweight =
            restarted.get_dns_lightweight_summary(DnsSummaryQueryParams::default()).await;
        assert_eq!(lightweight.total_queries, 0, "homepage card reads memory window only");

        // 新流量进入窗口后首页卡片恢复。
        let tx = restarted.get_dns_msg_channel().unwrap();
        tx.send(dns_metric(now_ms - 1_000)).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let summary = loop {
            let summary =
                restarted.get_dns_lightweight_summary(DnsSummaryQueryParams::default()).await;
            if summary.total_queries >= 1 {
                break summary;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for dns window ingest"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(summary.total_queries, 1);
        restarted.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_returns_promptly_while_connect_sender_alive() {
        let temp = tempfile::tempdir().unwrap();
        let engine = ConnectMetricEngine::new(
            temp.path().to_path_buf(),
            connect_config(MetricStoreBackend::Sqlite),
        )
        .await
        .unwrap();
        let tx = engine.get_connect_msg_channel().unwrap();
        let now_ms = now_ms();
        tx.send(connect_metric(1, 1_000, now_ms - 1_000, 100)).await.unwrap();

        // 回归:shutdown 不得等待外部仍持活的 Sender 释放。修复前 drain 循环
        // 会因通道永不完全关闭而永久阻塞(store 自身字段亦持有 sender clone)。
        let result = tokio::time::timeout(Duration::from_secs(5), engine.shutdown()).await;
        assert!(result.is_ok(), "shutdown blocked while connect sender is still alive");

        drop(tx);
    }

    #[tokio::test]
    async fn shutdown_returns_promptly_while_dns_sender_alive() {
        let temp = tempfile::tempdir().unwrap();
        let engine =
            DnsMetricEngine::new(temp.path().to_path_buf(), dns_config(MetricStoreBackend::Sqlite))
                .await
                .unwrap();
        let tx = engine.get_dns_msg_channel().unwrap();
        let now_ms = now_ms();
        tx.send(dns_metric(now_ms - 1_000)).await.unwrap();

        // 回归:dns server(landscape-dns)会长期持有 sender 且晚于 metric 服务停止,
        // 修复前此处与真实 shutdown 场景一样永久阻塞。
        let result = tokio::time::timeout(Duration::from_secs(5), engine.shutdown()).await;
        assert!(result.is_ok(), "shutdown blocked while dns sender is still alive");

        drop(tx);
    }
}

#[tokio::test]
async fn sqlite_requires_persistence_and_opens_only_the_requested_database() {
    let temp = tempfile::tempdir().unwrap();
    let engine =
        DnsMetricEngine::new(temp.path().into(), dns_config(MetricStoreBackend::Sqlite)).await;
    if !cfg!(feature = "metric-persistent") {
        assert!(engine.is_err());
        let connect = ConnectMetricEngine::new(
            temp.path().into(),
            connect_config(MetricStoreBackend::Sqlite),
        )
        .await;
        assert!(connect.is_err());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
        return;
    }
    let engine = engine.unwrap();
    let names = std::fs::read_dir(temp.path())
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(names.iter().all(|name| name.contains("_dns.sqlite")));
    assert!(!names.is_empty());
    engine.shutdown().await;
}
