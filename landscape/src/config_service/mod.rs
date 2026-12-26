pub mod enrolled_device_service;
pub mod firewall_blacklist_service;
pub mod gateway_rule_service;
pub mod iface_config;
pub mod iface_service;
pub mod static_nat4_mapping_service;
pub mod static_nat6_mapping_service;

use std::collections::HashSet;
use std::time::Duration;

use landscape_common::database::error::DbError;
use landscape_common::domain::geo::GeoFileCacheKey;
use landscape_common::event::dns::DstIpEvent;
use landscape_common::service::manager::{ServiceManager, ServiceStarterTrait};
use tokio::sync::{Notify, broadcast, broadcast::error::RecvError};

/// A failed refresh stays pending independently of the event that triggered it.
/// A pending full reload covers events received during backoff. Events that
/// arrive during the read remain queued for the next iteration.
#[derive(Default)]
pub(crate) struct PendingResync {
    retry_at: Option<(Duration, tokio::time::Instant)>,
}

impl PendingResync {
    pub(crate) fn record(&mut self, observer: &str, result: Result<(), DbError>) {
        self.retry_at = result.err().map(|error| {
            let delay = self
                .retry_at
                .map_or(Duration::from_millis(100), |(d, _)| (d * 2).min(Duration::from_secs(5)));
            tracing::error!(observer, %error, ?delay, "refresh failed, retrying full resync");
            (delay, tokio::time::Instant::now() + delay)
        });
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.retry_at.is_some()
    }

    pub(crate) async fn retry(&self) {
        // Receiving more events must not restart the timer.
        if let Some((_, deadline)) = self.retry_at {
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Retry brief startup outages before handing a persistent error to bootstrap.
/// No manager or competing config writers can race this initial snapshot.
pub(crate) async fn init_lan_services<
    H: ServiceStarterTrait,
    F: Future<Output = Result<Vec<H::Config>, DbError>>,
>(
    observer: &str,
    starter: H,
    mut load: impl FnMut() -> F,
) -> Result<ServiceManager<H>, DbError> {
    let mut pending = PendingResync::default();
    for _ in 0..3 {
        match load().await {
            Ok(configs) => return Ok(ServiceManager::init(configs, starter).await),
            Err(error) => pending.record(observer, Err(error)),
        }
        pending.retry().await;
    }
    Ok(ServiceManager::init(load().await?, starter).await)
}

/// A failed initial or controller-initiated refresh also wakes the observer.
pub(crate) fn request_on_failure(observer: &str, signal: &Notify, result: Result<(), DbError>) {
    if let Err(error) = result {
        tracing::error!(observer, %error, "refresh failed, requesting full resync");
        signal.notify_one();
    }
}

pub(crate) async fn observe_geo_changes<F: Future<Output = Result<(), DbError>>>(
    mut receiver: broadcast::Receiver<DstIpEvent>,
    observer: &str,
    signal: &Notify,
    mut refresh: impl FnMut(Option<HashSet<GeoFileCacheKey>>) -> F,
) {
    let mut pending = PendingResync::default();
    loop {
        let mut keys = tokio::select! {
            biased;
            _ = pending.retry(), if pending.is_pending() => None,
            _ = signal.notified(), if !pending.is_pending() => None,
            msg = receiver.recv() => match msg {
                Err(RecvError::Closed) => break,
                _ if pending.is_pending() => continue,
                Ok(DstIpEvent::GeoIpUpdated { changed_keys }) => Some(changed_keys),
                Err(RecvError::Lagged(missed)) => {
                    tracing::warn!(observer, missed, "missed GeoIP changes, resyncing");
                    None
                }
            }
        };
        loop {
            if keys.is_none() {
                receiver = receiver.resubscribe();
            }
            // A config edit can remove a GeoIP key while its read is in flight.
            tokio::select! {
                biased;
                _ = signal.notified() => keys = None,
                result = refresh(keys) => {
                    pending.record(observer, result);
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod observer_test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::device::EnrolledDevice;
    use landscape_common::domain::static_nat::{
        config4::RuntimeStaticNatMappingV4Config, config6::RuntimeStaticNatMappingV6Config,
    };
    use landscape_common::domain::wan::nat::dataplane::NatDataplane;
    use landscape_common::event::hub::{EnrolledDeviceEvent, EnrolledDeviceEventReader};
    use landscape_database::{provider::LandscapeDBServiceProvider, repository::Repository};
    use sea_orm::{ConnectionTrait, DatabaseConnection};
    use tokio::sync::broadcast;
    use uuid::Uuid;

    pub(crate) fn device(n: u8, network: Option<Uuid>) -> EnrolledDevice {
        serde_json::from_value(serde_json::json!({
            "name": format!("client-{n}"), "mac": format!("02:00:00:00:00:{n:02x}"),
            "ipv4": format!("192.168.5.{n}"), "ipv6": format!("fd00::{n:x}"),
            "lan_network_id": network,
        }))
        .unwrap()
    }

    pub(crate) async fn network(db: &LandscapeDBServiceProvider, vid: u16) -> Uuid {
        db.lan_network_store()
            .insert_unchecked(
                serde_json::from_value(serde_json::json!({
                    "name": format!("LAN {vid}"), "mode": {"t": "vlan_filtering", "vid": vid},
                }))
                .unwrap(),
            )
            .await
            .unwrap()
            .new
            .id
    }

    pub(crate) fn burst(
        n: usize,
    ) -> (broadcast::Sender<EnrolledDeviceEvent>, EnrolledDeviceEventReader) {
        let (tx, rx) = broadcast::channel(64);
        let event = EnrolledDeviceEvent::Deleted { old: device(99, None) };
        for _ in 0..n {
            tx.send(event.clone()).unwrap();
        }
        (tx, EnrolledDeviceEventReader::new(rx))
    }

    /// Only the service under test uses this connection. Fixture writes are unmetered.
    pub(crate) fn count_queries(store: &impl Repository) -> (DatabaseConnection, Arc<AtomicUsize>) {
        let mut db = store.db().clone();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        db.set_metric_callback(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        (db, queries)
    }

    /// Start an already lagged observer with its table hidden. Verify that it
    /// retries the failed SELECT on the timer, without another broadcast.
    pub(crate) async fn retry_lagged_read<F: Future<Output = ()> + Send + 'static>(
        store: &impl Repository,
        table: &str,
        observe: impl FnOnce(DatabaseConnection) -> F,
    ) -> tokio::task::JoinHandle<()> {
        let db = store.db();
        db.execute_unprepared(&format!("ALTER TABLE {table} RENAME TO unavailable")).await.unwrap();
        let (tx, mut reads) = tokio::sync::mpsc::unbounded_channel();
        let mut conn = db.clone();
        conn.set_metric_callback(move |info| {
            let _ = tx.send(info.failed);
        });
        tokio::time::pause();
        let task = tokio::spawn(observe(conn));
        // SQLite runs on another thread. Keep the runtime runnable so Tokio
        // can't auto-advance past the retry or pool deadline during real I/O.
        tokio::select! {
            _ = async {
                assert_eq!(reads.recv().await, Some(true));
                db.execute_unprepared(&format!("ALTER TABLE unavailable RENAME TO {table}")).await.unwrap();
                tokio::time::advance(Duration::from_millis(99)).await;
                tokio::task::yield_now().await;
                assert!(reads.is_empty());
                // The timer wheel rounds a sub-millisecond origin up to a tick.
                tokio::time::advance(Duration::from_millis(2)).await;
                assert_eq!(reads.recv().await, Some(false));
            } => {}
            _ = async {
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_secs(5) {
                    tokio::task::yield_now().await;
                }
            } => panic!("observer did not recover after the first retry"),
        }
        tokio::time::resume();
        task
    }

    pub(crate) fn report(name: &str, elapsed: Duration, queries: usize, syncs: usize) {
        if std::env::var_os("LANDSCAPE_OBSERVER_TIMINGS").is_some() {
            eprintln!("{name}: {elapsed:?}, SQL={queries}, syncs={syncs}");
        }
    }

    #[derive(Default)]
    pub(crate) struct RecordingNat {
        synced: tokio::sync::Notify,
        pub v4: Mutex<Vec<Vec<RuntimeStaticNatMappingV4Config>>>,
        pub v6: Mutex<Vec<Vec<RuntimeStaticNatMappingV6Config>>>,
    }

    impl RecordingNat {
        pub async fn wait_for_sync(&self) {
            tokio::time::timeout(Duration::from_secs(5), self.synced.notified()).await.unwrap();
        }
    }

    impl NatDataplane for RecordingNat {
        fn sync_static_nat4(&self, configs: &[RuntimeStaticNatMappingV4Config]) {
            self.v4.lock().unwrap().push(configs.to_vec());
            self.synced.notify_one();
        }

        fn sync_static_nat6(&self, configs: &[RuntimeStaticNatMappingV6Config]) {
            self.v6.lock().unwrap().push(configs.to_vec());
            self.synced.notify_one();
        }
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;
    use landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
    use landscape_common::service::{ServiceHandle, ServiceStatus};
    use tokio::sync::mpsc;
    use tokio::time::{Duration, Instant, timeout};
    use uuid::Uuid;

    #[tokio::test(start_paused = true)]
    async fn pending_geo_refresh_stops_on_close_before_retry_deadline() {
        let (tx, rx) = broadcast::channel(1);
        tx.send(DstIpEvent::GeoIpUpdated { changed_keys: HashSet::new() }).unwrap();
        let signal = Notify::new();
        let mut attempts = 0;
        let observer = observe_geo_changes(rx, "test", &signal, |_| {
            attempts += 1;
            std::future::ready(Err(DbError::database_msg("unavailable")))
        });
        let mut observer = Box::pin(observer);
        assert!(futures::poll!(&mut observer).is_pending());
        drop(tx);
        timeout(Duration::from_millis(1), observer).await.unwrap();
        assert_eq!(attempts, 1);
    }

    #[derive(Clone)]
    struct TestStarter(mpsc::UnboundedSender<Uuid>);

    #[async_trait::async_trait]
    impl ServiceStarterTrait for TestStarter {
        type Config = DHCPv4ServiceConfig;

        async fn start(&self, config: Self::Config) -> ServiceHandle {
            let handle = ServiceHandle::new();
            handle.just_change_status(ServiceStatus::Disabled);
            self.0.send(config.lan_network_id).unwrap();
            handle
        }
    }

    #[tokio::test(start_paused = true)]
    async fn transient_startup_read_failure_still_registers_all_lan_services() {
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        let (tx, mut started) = mpsc::unbounded_channel();
        let start = Instant::now();
        let manager = init_lan_services("test", TestStarter(tx), || async {
            if start.elapsed() < Duration::from_millis(250) {
                return Err(DbError::database_msg("temporarily unavailable"));
            }
            Ok(ids.map(DHCPv4ServiceConfig::new).to_vec())
        })
        .await
        .unwrap();
        let mut actual = HashSet::new();
        for _ in ids {
            actual.insert(timeout(Duration::from_secs(1), started.recv()).await.unwrap().unwrap());
        }
        assert_eq!(actual, HashSet::from(ids));
        let statuses = manager.get_all_status().await;
        assert_eq!(statuses.len(), 2);
        assert!(ids.iter().all(|id| statuses.contains_key(&id.to_string())));
        manager.stop_all().await;
    }

    #[tokio::test(start_paused = true)]
    async fn permanent_startup_failure_reaches_bootstrap() {
        let result =
            init_lan_services("test", TestStarter(mpsc::unbounded_channel().0), || async {
                Err(DbError::database_msg("unavailable"))
            })
            .await;
        assert!(result.is_err());
    }
}
