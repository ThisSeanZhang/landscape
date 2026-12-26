use landscape_common::database::store::InternalConfigStore;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv6Addr,
    sync::Arc,
    time::Duration,
};

use landscape_common::LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::domain::static_nat::config6::{
    StaticNatMappingV6Config, StaticNatV6PortConfig, StaticNatV6Target,
};
use landscape_common::domain::wan::nat::dataplane::NatDataplane;
use landscape_common::utils::time::get_f64_timestamp;
use landscape_core::lan_device::LanDeviceDirectory;
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::static_nat_mapping_v6::repository::StaticNatMappingV6Repository;
use tokio::sync::{Notify, watch};
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::PendingResync;

// Keep keys even for absent devices so their first usable address is observed.
type DeviceIpv6Cache = HashMap<Uuid, HashSet<Ipv6Addr>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Refresh {
    Initial,
    Rules,
    Directory,
}

#[derive(Clone)]
pub struct StaticNat6MappingService {
    store: StaticNatMappingV6Repository,
    wan_iid: Arc<u64>,
    directory: Arc<LanDeviceDirectory>,
    dataplane: Arc<dyn NatDataplane>,
    refresh_notify: Arc<Notify>,
    cancel: CancellationToken,
}

impl StaticNat6MappingService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        directory: Arc<LanDeviceDirectory>,
        wan_iid: Arc<u64>,
        dataplane: Arc<dyn NatDataplane>,
    ) -> Self {
        let service = Self {
            store: store_provider.static_nat_mapping_v6_store(),
            wan_iid,
            directory,
            dataplane,
            refresh_notify: Arc::new(Notify::new()),
            cancel: CancellationToken::new(),
        };

        let directory_watch = service.directory.subscribe_watch();
        let mut devices = None;
        let mut pending = PendingResync::default();
        pending.record(
            task_label::task::NAT_STATIC_V6_OBSERVER,
            service.refresh_once(&mut devices, Refresh::Initial).await,
        );
        service.spawn_refresh_worker(directory_watch, devices, pending);

        service
    }

    fn spawn_refresh_worker(
        &self,
        mut directory_watch: watch::Receiver<()>,
        mut devices: Option<DeviceIpv6Cache>,
        mut pending: PendingResync,
    ) {
        let this = self.clone();
        spawn_task(task_label::task::NAT_STATIC_V6_OBSERVER, async move {
            let cancel = this.cancel.clone();
            if cancel.is_cancelled() {
                return;
            }

            let mut ticker = interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;

            let mut directory_alive = true;
            loop {
                let retrying = pending.is_pending();
                let refresh = tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = pending.retry(), if retrying => {
                        if devices.is_none() { Refresh::Initial } else { Refresh::Rules }
                    }
                    changed = directory_watch.changed(), if directory_alive && !retrying => {
                        if changed.is_err() {
                            directory_alive = false;
                            continue;
                        }
                        Refresh::Directory
                    }
                    _ = this.refresh_notify.notified(), if !retrying => Refresh::Rules,
                    _ = ticker.tick(), if !retrying => Refresh::Rules,
                };

                pending.record(
                    task_label::task::NAT_STATIC_V6_OBSERVER,
                    this.refresh_once(&mut devices, refresh).await,
                );
            }

            tracing::info!("static NAT v6 refresh worker stopped");
        });
    }

    // --- Runtime ---

    pub fn request_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }

    fn device_addresses(&self, ids: impl Iterator<Item = Uuid>) -> DeviceIpv6Cache {
        let snapshot = self.directory.snapshot();
        let mut devices = DeviceIpv6Cache::new();
        for id in ids {
            devices.entry(id).or_insert_with(|| {
                snapshot
                    .by_device_id
                    .get(&id)
                    .into_iter()
                    .flat_map(|entry| entry.ipv6_addrs.keys().copied())
                    .filter(is_usable_dynamic_ipv6)
                    .collect()
            });
        }
        devices
    }

    async fn refresh_once(
        &self,
        last: &mut Option<DeviceIpv6Cache>,
        refresh: Refresh,
    ) -> Result<(), DbError> {
        if refresh == Refresh::Directory
            && let Some(previous) = last.as_ref()
            && (previous.is_empty() || self.device_addresses(previous.keys().copied()) == *previous)
        {
            return Ok(());
        }

        // The cache is only a wakeup filter. Once we need to publish, derive
        // both the targets and the runtime mappings from this one rule read.
        let mut rules = self.store.list().await?;
        if refresh == Refresh::Initial && rules.is_empty() {
            rules = self
                .store
                .upsert_many_unchecked(default_static_mapping_v6_rules())
                .await?
                .into_iter()
                .map(|change| change.new)
                .collect();
        }
        let ids = rules
            .iter()
            .filter(|rule| rule.enable)
            .filter_map(|rule| match &rule.lan_target {
                Some(StaticNatV6Target::Device { device_ids }) => Some(device_ids),
                _ => None,
            })
            .flatten()
            .copied();
        let devices = self.device_addresses(ids);
        let configs = StaticNatMappingV6Repository::resolve_runtime_configs_v6(
            rules,
            *self.wan_iid,
            &devices,
        );
        self.dataplane.sync_static_nat6(&configs);
        *last = Some(devices);
        Ok(())
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for StaticNat6MappingService {
    type Id = Uuid;
    type Config = StaticNatMappingV6Config;
    type Store = StaticNatMappingV6Repository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::domain::static_nat::error::StaticNatConfigError::NotFound(id).into()
    }

    async fn notify_changed(&self, _changes: Vec<Change<Self::Config>>) {
        self.request_refresh();
    }

    async fn notify_deleted(&self, _old: Self::Config) {
        self.request_refresh();
    }
}

fn is_usable_dynamic_ipv6(ip: &Ipv6Addr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_unicast_link_local())
}

fn default_static_mapping_v6_rules() -> Vec<StaticNatMappingV6Config> {
    vec![StaticNatMappingV6Config {
        name: None,
        wan_link_id: None,
        wan_iface_name: None,
        lan_target: Some(StaticNatV6Target::Local),
        l4_protocols: vec![17],
        id: Uuid::new_v4(),
        enable: true,
        remark: "Default DHCPv6 Client Port".to_string(),
        update_at: get_f64_timestamp(),
        port_config: StaticNatV6PortConfig::Ports {
            ports: vec![LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT],
        },
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config_service::observer_test_support::*;
    use landscape_common::domain::device::EnrolledDevice;
    use landscape_common::event::hub::{
        EventHub, IPv6AssignEvent, IPv6AssignEventSender, IPv6AssignInfo, Ipv6AssignAddress,
    };
    use std::{sync::atomic::Ordering, time::Instant};

    fn test_directory(
        clients: Vec<EnrolledDevice>,
    ) -> (Arc<LanDeviceDirectory>, IPv6AssignEventSender) {
        let hub = EventHub::new();
        let changes = hub.ipv6_sender();
        let sender = hub.lan_device_sender();
        let events = hub.spawn();
        let directory = LanDeviceDirectory::new(
            clients,
            sender,
            events.subscribe_device(),
            events.subscribe_ipv4_assign(),
            events.subscribe_ipv6_assign(),
            events.subscribe_lan_discovery(),
        );
        (directory, changes)
    }

    async fn publish(
        tx: &IPv6AssignEventSender,
        watch: &mut watch::Receiver<()>,
        device: &EnrolledDevice,
        ips: &[Ipv6Addr],
    ) {
        // Advance only the directory debounce in virtual time. SQLite and the
        // refresh measurements use the real clock.
        tokio::time::pause();
        tx.send(IPv6AssignEvent::Flush(IPv6AssignInfo {
            iface_name: "lan".into(),
            mac: device.mac,
            device_id: Some(device.id),
            ips: ips.iter().copied().map(Ipv6AssignAddress::slaac).collect(),
        }))
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), watch.changed()).await.unwrap().unwrap();
        tokio::time::resume();
    }

    // Replay the previous directory path on the same published snapshot.
    async fn unfiltered_refresh(service: &StaticNat6MappingService) {
        let devices = service
            .directory
            .snapshot()
            .ipv6_sets_by_device_id()
            .into_iter()
            .map(|(id, ips)| {
                (id, ips.into_iter().filter(is_usable_dynamic_ipv6).collect::<HashSet<_>>())
            })
            .filter(|(_, ips)| !ips.is_empty())
            .collect();
        let runtime =
            service.store.list_runtime_configs_v6(*service.wan_iid, &devices).await.unwrap();
        service.dataplane.sync_static_nat6(&runtime);
    }

    #[tokio::test]
    #[ignore = "legacy replay timing benchmark, run with LANDSCAPE_OBSERVER_TIMINGS=1"]
    async fn nat6_legacy_directory_replay_benchmark() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let (conn, queries) = count_queries(&db.static_nat_mapping_v6_store());
        let network = Uuid::new_v4();
        let clients: Vec<_> = (1..=26).map(|n| device(n, Some(network))).collect();
        let (directory, changes) = test_directory(clients.clone());
        let mut watch = directory.subscribe_watch();
        let nat = Arc::new(RecordingNat::default());
        let service = StaticNat6MappingService {
            store: StaticNatMappingV6Repository::new(conn),
            directory,
            wan_iid: Arc::new(42),
            dataplane: nat.clone(),
            refresh_notify: Default::default(),
            cancel: CancellationToken::new(),
        };
        let mut cache = None;
        service.refresh_once(&mut cache, Refresh::Initial).await.unwrap();
        assert_eq!(nat.v6.lock().unwrap()[0][0].lan_ipv6, Ipv6Addr::from(42u128));
        assert!(cache.as_ref().unwrap().is_empty());

        for (name, count) in [("local", 1000), ("unrelated", 200)] {
            if name == "unrelated" {
                for (i, enable) in [(0, true), (1, false)] {
                    let mut rule = default_static_mapping_v6_rules().remove(0);
                    rule.enable = enable;
                    rule.lan_target =
                        Some(StaticNatV6Target::Device { device_ids: vec![clients[i].id] });
                    db.static_nat_mapping_v6_store().insert_unchecked(rule).await.unwrap();
                }
                let initial = "fd00::10".parse().unwrap();
                publish(&changes, &mut watch, &clients[0], &[initial]).await;
                service.refresh_once(&mut cache, Refresh::Rules).await.unwrap();
                let watched = cache.as_ref().unwrap();
                assert_eq!(watched.len(), 1);
                assert_eq!(watched[&clients[0].id], HashSet::from([initial]));
            }
            queries.store(0, Ordering::Relaxed);
            nat.v6.lock().unwrap().clear();
            let mut before = Duration::ZERO;
            let mut after = Duration::ZERO;
            let mut before_counts = (0, 0);
            let mut after_counts = (0, 0);
            for i in 0..count {
                let addr = Ipv6Addr::from((0xfd01u128 << 112) + i as u128 + 1);
                publish(&changes, &mut watch, &clients[1 + i % 25], &[addr]).await;
                let start = Instant::now();
                unfiltered_refresh(&service).await;
                before += start.elapsed();
                before_counts.0 += queries.swap(0, Ordering::Relaxed);
                before_counts.1 += std::mem::take(&mut *nat.v6.lock().unwrap()).len();
                let start = Instant::now();
                service.refresh_once(&mut cache, Refresh::Directory).await.unwrap();
                after += start.elapsed();
                after_counts.0 += queries.swap(0, Ordering::Relaxed);
                after_counts.1 += std::mem::take(&mut *nat.v6.lock().unwrap()).len();
            }
            assert_eq!(before_counts, (count, count));
            assert_eq!(after_counts, (0, 0));
            report(
                &format!("NAT6 {name} {count} before"),
                before,
                before_counts.0,
                before_counts.1,
            );
            report(&format!("NAT6 {name} {count} after"), after, after_counts.0, after_counts.1);
        }
    }

    #[tokio::test]
    async fn nat6_uses_one_rule_snapshot_and_skips_unrelated_directory_updates() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.static_nat_mapping_v6_store();
        let (conn, queries) = count_queries(&store);
        let network = Uuid::new_v4();
        let clients = [device(10, Some(network)), device(11, Some(network))];
        let (directory, changes) = test_directory(clients.to_vec());
        let mut watch = directory.subscribe_watch();
        let nat = Arc::new(RecordingNat::default());
        let service = StaticNat6MappingService {
            store: StaticNatMappingV6Repository::new(conn),
            directory,
            wan_iid: Arc::new(42),
            dataplane: nat.clone(),
            refresh_notify: Default::default(),
            cancel: CancellationToken::new(),
        };
        let mut cache = None;
        let mut rule = default_static_mapping_v6_rules().remove(0);
        let ips = ["fd00::10".parse().unwrap(), "fd00::11".parse().unwrap()];
        for i in [0, 1] {
            publish(&changes, &mut watch, &clients[i], &[ips[i]]).await;
        }
        // Switch the same rule from A to B, both with live addresses. There
        // must never be a second query between target selection and resolution.
        for i in [1, 0] {
            rule.lan_target = Some(StaticNatV6Target::Device { device_ids: vec![clients[i].id] });
            store.upsert_unchecked(rule.clone()).await.unwrap();
            service.refresh_once(&mut cache, Refresh::Rules).await.unwrap();
            assert_eq!(queries.swap(0, Ordering::Relaxed), 1);
            assert_eq!(
                cache.as_ref().unwrap(),
                &HashMap::from([(clients[i].id, HashSet::from([ips[i]]))])
            );
            let syncs = std::mem::take(&mut *nat.v6.lock().unwrap());
            assert_eq!((syncs.len(), syncs[0].len(), syncs[0][0].lan_ipv6), (1, 1, ips[i]));
        }
        publish(&changes, &mut watch, &clients[1], &[]).await;
        service.refresh_once(&mut cache, Refresh::Directory).await.unwrap();
        assert_eq!(queries.swap(0, Ordering::Relaxed), 0);
        assert!(nat.v6.lock().unwrap().is_empty());

        let ula = "fd00::1234".parse().unwrap();
        let link_local = "fe80::abcd".parse().unwrap();
        for (ips, expected) in
            [(vec![ula], 1), (vec![ula, link_local], 0), (vec![link_local], 1), (vec![ula], 1)]
        {
            publish(&changes, &mut watch, &clients[0], &ips).await;
            service.refresh_once(&mut cache, Refresh::Directory).await.unwrap();
            assert_eq!(queries.swap(0, Ordering::Relaxed), expected);
            let syncs = std::mem::take(&mut *nat.v6.lock().unwrap());
            assert_eq!(syncs.len(), expected);
            if let Some(runtime) = syncs.first() {
                assert_eq!(runtime.iter().any(|r| r.lan_ipv6 == ula), ips.contains(&ula));
            }
        }
    }

    #[tokio::test]
    async fn nat6_observer_forces_startup_config_changes_and_periodic_reconciliation() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let client = device(10, Some(network(&db, 1).await));
        db.enrolled_device_store().insert_unchecked(client.clone()).await.unwrap();
        let (directory, changes) = test_directory(vec![client.clone()]);
        let mut watch = directory.subscribe_watch();
        let nat = Arc::new(RecordingNat::default());
        let service = StaticNat6MappingService::new(db, directory, Arc::new(42), nat.clone()).await;
        assert_eq!(nat.v6.lock().unwrap().len(), 1);
        nat.wait_for_sync().await;
        let mut rule = default_static_mapping_v6_rules().remove(0);
        rule.port_config = StaticNatV6PortConfig::Ports { ports: vec![9000] };
        rule.lan_target = Some(StaticNatV6Target::Device { device_ids: vec![client.id] });
        let mut rule = service.insert(rule).await.unwrap();
        nat.wait_for_sync().await;
        assert_eq!(nat.v6.lock().unwrap()[1].len(), 1);
        publish(&changes, &mut watch, &client, &["fd00::10".parse().unwrap()]).await;
        nat.wait_for_sync().await;
        assert_eq!(nat.v6.lock().unwrap()[2].len(), 2);

        rule.enable = false;
        let rule = service.update(rule).await.unwrap();
        nat.wait_for_sync().await;
        assert_eq!(nat.v6.lock().unwrap()[3].len(), 1);
        service.delete(rule.id).await.unwrap();
        nat.wait_for_sync().await;
        assert_eq!(nat.v6.lock().unwrap().len(), 5);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::time::resume();
        nat.wait_for_sync().await;
        let calls = nat.v6.lock().unwrap();
        assert_eq!(calls.len(), 6);
        assert_eq!(calls[5], calls[0]);
        service.stop();
    }

    #[test]
    fn default_dhcpv6_rule_targets_local_wan_iid() {
        let rules = default_static_mapping_v6_rules();
        assert_eq!(rules.len(), 1);
        assert!(matches!(rules[0].lan_target, Some(StaticNatV6Target::Local)));
    }
}
