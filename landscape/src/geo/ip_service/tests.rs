use std::{collections::HashMap, net::IpAddr};

use landscape_core::geo_cache::{GeoCacheDatabase, IpCacheRepository};
use landscape_protobuf::{IpSnapshotReader, IpSnapshotWriter};
use tempfile::tempdir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use landscape_common::domain::flow::{ip_mark::IpConfig, mark::FlowMark, runtime::IpMarkInfo};

use super::finalize_runtime_rules;
use super::snapshot_pipeline::stream_snapshot_cache_events;

#[tokio::test]
async fn snapshot_events_stream_into_ip_cache() {
    let dir = tempdir().unwrap();
    let snapshot_path = dir.path().join("ip.snap");
    let mut writer = IpSnapshotWriter::create(&snapshot_path, Uuid::new_v4()).unwrap();
    writer.start_key("cn").unwrap();
    writer.write_cidr("10.1.2.3".parse().unwrap(), 8).unwrap();
    writer.write_cidr("2001:db8::1".parse().unwrap(), 32).unwrap();
    writer.end_key().unwrap();
    writer.start_key("EMPTY").unwrap();
    writer.end_key().unwrap();
    writer.finish().unwrap();

    let reader = IpSnapshotReader::open(&snapshot_path).unwrap();
    let changed: HashMap<String, String> = reader.index().content_hashes_hex();
    let repo = IpCacheRepository::new(GeoCacheDatabase::ip_mem().await);
    let (tx, rx) = mpsc::channel(4);
    let producer = tokio::task::spawn_blocking(move || {
        stream_snapshot_cache_events(reader, changed, tx, CancellationToken::new())
    });

    let outcomes = repo.replace_stream("geoip", rx).await.unwrap();
    producer.await.unwrap().unwrap();

    assert_eq!(outcomes.len(), 2);
    let entry = repo.load_entry("geoip", "CN").await.unwrap().unwrap();
    assert_eq!(entry.values.len(), 2);
    assert_eq!(entry.values[0].ip, "10.0.0.0".parse::<IpAddr>().unwrap());
    assert_eq!(entry.values[0].prefix, 8);
    assert_eq!(entry.values[1].prefix, 32);
    assert!(repo.load_entry("geoip", "EMPTY").await.unwrap().unwrap().values.is_empty());
}

#[test]
fn runtime_dedup_keeps_lowest_priority_number() {
    let cidr = IpConfig { ip: "10.0.0.0".parse().unwrap(), prefix: 8 };
    let rules = vec![
        IpMarkInfo {
            mark: FlowMark::default(),
            cidr: cidr.clone(),
            priority: 20,
            qos: 0,
        },
        IpMarkInfo {
            mark: FlowMark::default(),
            cidr: cidr.clone(),
            priority: 5,
            qos: 0,
        },
        IpMarkInfo {
            mark: FlowMark::default(),
            cidr: IpConfig { ip: "2001:db8::".parse().unwrap(), prefix: 32 },
            priority: 10,
            qos: 0,
        },
    ];

    let rules = finalize_runtime_rules(rules);
    assert_eq!(rules.len(), 2);
    let ipv4 = rules.iter().find(|rule| rule.cidr == cidr).unwrap();
    assert_eq!(ipv4.priority, 5);
}

#[tokio::test]
async fn partial_geo_read_preserves_both_live_maps_until_a_complete_retry() {
    use std::{sync::Arc, time::Duration};

    use crate::flow::dst_ip_rule_service::DstIpRuleService;
    use landscape_common::{
        database::controller::ConfigStoreController,
        domain::{
            flow::{
                L4ProtoMatch, PortMarkInfo, PortRuleConfig, RuntimeFlowConfig, WanIPRuleSource,
                WanIpRuleConfig, dataplane::FlowRuleDataplane,
            },
            geo::GeoConfigKey,
        },
    };
    use landscape_core::geo_cache::IpCidrRow;
    use landscape_database::provider::LandscapeDBServiceProvider;
    use tokio::sync::{broadcast, watch};

    struct Marks(watch::Sender<(Vec<IpMarkInfo>, Vec<PortMarkInfo>)>);
    impl FlowRuleDataplane for Marks {
        fn sync_flow_matches(&self, _: &[RuntimeFlowConfig]) {}
        fn invalidate_lan_cache(&self) {}
        fn set_dst_ip_marks(&self, _: u32, _: Vec<IpMarkInfo>) {
            panic!("expected combined publication")
        }
        fn try_set_dst_marks(
            &self,
            _: u32,
            ips: Vec<IpMarkInfo>,
            ports: Vec<PortMarkInfo>,
        ) -> Result<(), String> {
            self.0.send((ips, ports)).unwrap();
            Ok(())
        }
    }

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let pool = GeoCacheDatabase::ip_mem().await;
    let mut geo = super::GeoIpService::new_for_test(db.clone()).await;
    geo.cache = IpCacheRepository::new(pool.clone());
    let cidrs = vec![
        IpCidrRow::from_ip("192.0.2.0".parse().unwrap(), 24),
        IpCidrRow::from_ip("2001:db8::".parse().unwrap(), 32),
    ];
    geo.cache.replace_by_name("geoip", "CN", "first", cidrs.clone()).await.unwrap();
    let (tx, mut live) = watch::channel(Default::default());
    let dst =
        DstIpRuleService::new(db, geo.clone(), broadcast::channel(1).1, Arc::new(Marks(tx))).await;
    let key = |key: &str| {
        WanIPRuleSource::GeoKey(GeoConfigKey {
            name: "geoip".into(),
            key: key.into(),
            inverse: false,
            attribute_key: None,
        })
    };
    let mut config = dst
        .insert(WanIpRuleConfig {
            id: Uuid::new_v4(),
            name: None,
            index: 1,
            enable: true,
            mark: FlowMark::default(),
            qos: None,
            source: vec![
                key("MISSING"),
                key("CN"),
                WanIPRuleSource::Port(PortRuleConfig {
                    protocol: L4ProtoMatch::Udp,
                    start_port: 443,
                    end_port: 443,
                }),
            ],
            remark: String::new(),
            flow_id: 0,
            override_dns: false,
            update_at: 0.0,
        })
        .await
        .unwrap();
    let previous = live.borrow_and_update().clone();
    assert_eq!((previous.0.len(), previous.1.len()), (2, 1), "a missing key is valid");

    // SQLite returns one good prefix before the malformed second row.
    let damaged = sea_orm::sqlx::query("UPDATE geo_ip_cidrs SET network = X'00' WHERE seq = 1")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(damaged.rows_affected(), 1);
    config.source.pop();
    assert!(geo.convert_config_to_runtime_rule(vec![config.clone()]).await.is_err());
    dst.update(config).await.unwrap();
    assert!(!live.has_changed().unwrap());
    assert_eq!(*live.borrow(), previous);

    // Repair the database without sending any new update notification.
    geo.cache.replace_by_name("geoip", "CN", "restored", cidrs).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), live.changed()).await.unwrap().unwrap();
    let restored = live.borrow();
    assert_eq!(restored.0, previous.0);
    assert!(restored.1.is_empty());
}
