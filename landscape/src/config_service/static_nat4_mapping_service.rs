use landscape_common::database::store::InternalConfigStore;
use std::net::Ipv4Addr;
use std::sync::Arc;

use landscape_common::LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::domain::static_nat::config::StaticMapPair;
use landscape_common::domain::static_nat::config4::{
    RuntimeStaticNatMappingV4Config, StaticNatMappingV4Config, StaticNatV4Target,
};
use landscape_common::domain::static_nat::error::StaticNatConfigError;
use landscape_common::domain::wan::nat::dataplane::NatDataplane;
use landscape_common::event::hub::EnrolledDeviceEventReader;
use landscape_common::utils::time::get_f64_timestamp;
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::static_nat_mapping_v4::repository::StaticNatMappingV4Repository;
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;

use super::{enrolled_device_service::observe_device_batches, request_on_failure};

#[derive(Clone)]
pub struct StaticNat4MappingService {
    store: StaticNatMappingV4Repository,
    dataplane: Arc<dyn NatDataplane>,
    resync: Arc<Notify>,
    last_runtime_configs: Arc<Mutex<Option<Vec<RuntimeStaticNatMappingV4Config>>>>,
}

impl StaticNat4MappingService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        device_reader: EnrolledDeviceEventReader,
        dataplane: Arc<dyn NatDataplane>,
    ) -> Self {
        let service = Self {
            store: store_provider.static_nat_mapping_v4_store(),
            dataplane,
            last_runtime_configs: Arc::default(),
            resync: Arc::default(),
        };

        let is_empty = service.store.list().await.is_ok_and(|l| l.is_empty());
        if is_empty {
            service.init_default_rules().await;
        }

        service.refresh_runtime_rules().await;

        let this = service.clone();
        spawn_task(task_label::task::NAT_STATIC_V4_OBSERVER, async move {
            this.observe_devices(device_reader).await;
        });

        service
    }

    async fn init_default_rules(&self) {
        if let Err(error) =
            self.store.upsert_many_unchecked(default_static_mapping_v4_rules()).await
        {
            tracing::error!("failed to seed default static NAT v4 rules: {error:?}");
        }
    }

    pub async fn check_port_conflict(
        &self,
        wan_port: u16,
        protocols: &[u8],
    ) -> Result<Option<StaticNatConfigError>, DbError> {
        for (iface_name, nat_config) in self.store.enabled_link_nats().await? {
            for proto in protocols {
                let range = match *proto {
                    6 => &nat_config.tcp_range,
                    17 => &nat_config.udp_range,
                    _ => continue,
                };
                if wan_port >= range.start && wan_port <= range.end {
                    return Ok(Some(StaticNatConfigError::PortConflict {
                        port: wan_port,
                        iface_name,
                        protocol: *proto,
                        start: range.start,
                        end: range.end,
                    }));
                }
            }
        }
        Ok(None)
    }

    // --- Runtime ---

    async fn observe_devices(&self, reader: EnrolledDeviceEventReader) {
        observe_device_batches(
            reader,
            task_label::task::NAT_STATIC_V4_OBSERVER,
            &self.resync,
            || self.try_refresh_runtime_rules(),
        )
        .await;
    }

    async fn refresh_runtime_rules(&self) {
        request_on_failure(
            task_label::task::NAT_STATIC_V4_OBSERVER,
            &self.resync,
            self.try_refresh_runtime_rules().await,
        );
    }

    async fn try_refresh_runtime_rules(&self) -> Result<(), DbError> {
        // Serialize the read and publication with controller-initiated refreshes.
        let mut last = self.last_runtime_configs.lock().await;
        let configs = self.store.list_runtime_configs_v4().await?;
        if last.as_ref() != Some(&configs) {
            self.dataplane.sync_static_nat4(&configs);
            *last = Some(configs);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for StaticNat4MappingService {
    type Id = Uuid;
    type Config = StaticNatMappingV4Config;
    type Store = StaticNatMappingV4Repository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        StaticNatConfigError::NotFound(id).into()
    }

    async fn notify_changed(&self, _changes: Vec<Change<Self::Config>>) {
        self.refresh_runtime_rules().await;
    }

    async fn notify_deleted(&self, _old: Self::Config) {
        self.refresh_runtime_rules().await;
    }
}

fn default_static_mapping_v4_rules() -> Vec<StaticNatMappingV4Config> {
    let mut result = Vec::with_capacity(4);
    // DHCPv4 Client
    result.push(StaticNatMappingV4Config {
        name: None,
        wan_link_id: None,
        wan_iface_name: None,
        lan_target: Some(StaticNatV4Target::address(Ipv4Addr::UNSPECIFIED)),
        l4_protocols: vec![17],
        id: Uuid::new_v4(),
        enable: true,
        remark: "Default DHCPv4 Client Port".to_string(),
        update_at: get_f64_timestamp(),
        mapping_pair_ports: vec![StaticMapPair {
            wan_port: LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT,
            lan_port: LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT,
        }],
    });
    #[cfg(debug_assertions)]
    {
        result.push(StaticNatMappingV4Config {
            name: None,
            wan_link_id: None,
            wan_iface_name: None,
            lan_target: Some(StaticNatV4Target::address(Ipv4Addr::UNSPECIFIED)),
            l4_protocols: vec![6, 17],
            id: Uuid::new_v4(),
            enable: true,
            remark: "For Test".to_string(),
            update_at: get_f64_timestamp(),
            mapping_pair_ports: vec![StaticMapPair { wan_port: 8080, lan_port: 8081 }],
        });
        result.push(StaticNatMappingV4Config {
            name: None,
            wan_link_id: None,
            wan_iface_name: None,
            lan_target: Some(StaticNatV4Target::address(Ipv4Addr::UNSPECIFIED)),
            l4_protocols: vec![6],
            id: Uuid::new_v4(),
            enable: true,
            remark: String::new(),
            update_at: get_f64_timestamp(),
            mapping_pair_ports: vec![StaticMapPair { wan_port: 5173, lan_port: 5173 }],
        });
        result.push(StaticNatMappingV4Config {
            name: None,
            wan_link_id: None,
            wan_iface_name: None,
            lan_target: Some(StaticNatV4Target::address(Ipv4Addr::UNSPECIFIED)),
            l4_protocols: vec![6],
            id: Uuid::new_v4(),
            enable: true,
            remark: String::new(),
            update_at: get_f64_timestamp(),
            mapping_pair_ports: vec![StaticMapPair { wan_port: 22, lan_port: 22 }],
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use std::{sync::atomic::Ordering, time::Instant};

    use landscape_common::event::hub::EnrolledDeviceEvent;
    use landscape_database::repository::Repository;
    use sea_orm::ConnectionTrait;

    use super::*;
    use crate::config_service::observer_test_support::*;

    #[tokio::test]
    async fn failed_read_preserves_nat4_rules_and_cache_but_valid_empty_clears_them() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let nat = Arc::new(RecordingNat::default());
        let service = StaticNat4MappingService::new(db, burst(0).1, nat.clone()).await;
        let initial = nat.v4.lock().unwrap()[0].clone();
        assert!(!initial.is_empty());

        let conn = service.store.db();
        conn.execute_unprepared("ALTER TABLE static_nat_mapping_v4_configs RENAME TO unavailable")
            .await
            .unwrap();
        service.refresh_runtime_rules().await;
        assert_eq!(nat.v4.lock().unwrap().as_slice(), std::slice::from_ref(&initial));
        assert_eq!(service.last_runtime_configs.lock().await.as_ref(), Some(&initial));

        conn.execute_unprepared("ALTER TABLE unavailable RENAME TO static_nat_mapping_v4_configs")
            .await
            .unwrap();
        service.refresh_runtime_rules().await;
        assert_eq!(nat.v4.lock().unwrap().len(), 1);
        conn.execute_unprepared("DELETE FROM static_nat_mapping_v4_configs").await.unwrap();
        service.refresh_runtime_rules().await;
        assert_eq!(*nat.v4.lock().unwrap(), [initial, vec![]]);
    }

    #[tokio::test]
    async fn nat4_observer_recovers_from_lag_and_coalesces_bursts() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let mut client = device(10, Some(network(&db, 1).await));
        let devices = db.enrolled_device_store();
        devices.insert_unchecked(client.clone()).await.unwrap();
        let mut rule = default_static_mapping_v4_rules().remove(0);
        rule.lan_target = Some(StaticNatV4Target::Device { device_id: client.id });
        db.static_nat_mapping_v4_store().insert_unchecked(rule).await.unwrap();
        let (conn, queries) = count_queries(&db.static_nat_mapping_v4_store());
        let nat = Arc::new(RecordingNat::default());
        let service = StaticNat4MappingService {
            store: StaticNatMappingV4Repository::new(conn),
            dataplane: nat.clone(),
            last_runtime_configs: Default::default(),
            resync: Arc::default(),
        };

        for before in [true, false] {
            let (tx, mut rx) = burst(64);
            drop(tx);
            *service.last_runtime_configs.lock().await = None;
            nat.v4.lock().unwrap().clear();
            let start = Instant::now();
            if before {
                for _ in 0..64 {
                    rx.recv().await.unwrap();
                    service.refresh_runtime_rules().await;
                }
            } else {
                service.observe_devices(rx).await;
            }
            let reads = queries.swap(0, Ordering::Relaxed);
            let syncs = nat.v4.lock().unwrap().len();
            report(
                if before { "NAT4 64 before" } else { "NAT4 64 after" },
                start.elapsed(),
                reads,
                syncs,
            );
            assert_eq!((reads, syncs), (if before { 128 } else { 2 }, 1));
            nat.wait_for_sync().await;
        }

        let old = client.clone();
        client.ipv4 = Some("192.168.5.11".parse().unwrap());
        devices.upsert_unchecked(client.clone()).await.unwrap();
        let (tx, rx) = burst(129);
        let task = retry_lagged_read(
            &db.static_nat_mapping_v4_store(),
            "static_nat_mapping_v4_configs",
            |conn| async move {
                let mut service = service;
                service.store = StaticNatMappingV4Repository::new(conn);
                service.observe_devices(rx).await;
            },
        )
        .await;
        nat.wait_for_sync().await;
        assert_eq!(nat.v4.lock().unwrap()[1][0].lan_ipv4, client.ipv4.unwrap());

        devices.upsert_unchecked(old.clone()).await.unwrap();
        tx.send(EnrolledDeviceEvent::Updated { old: Some(client), new: old.clone() }).unwrap();
        drop(tx);
        task.await.unwrap();
        assert_eq!(nat.v4.lock().unwrap()[2][0].lan_ipv4, old.ipv4.unwrap());
    }
}
