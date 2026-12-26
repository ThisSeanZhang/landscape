use std::collections::HashMap;

use futures::FutureExt;
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::{
    error::DbError,
    store::{Change, ConfigStore},
};
use landscape_common::domain::device::{
    DeviceTag, EnrolledDevice, EnrolledDeviceConfigError, EnrolledDeviceError,
};
use landscape_common::event::hub::{
    EnrolledDeviceEvent, EnrolledDeviceEventReader, EnrolledDeviceEventSender,
};
use landscape_database::dhcp_v4_server::repository::DHCPv4ServerRepository;
use landscape_database::enrolled_device::repository::EnrolledDeviceRepository;
use landscape_database::enrolled_device::tag::DeviceTagRepository;
use landscape_database::provider::LandscapeDBServiceProvider;
use tokio::sync::{Notify, broadcast::error::RecvError};
use uuid::Uuid;

use super::PendingResync;

/// Consumers that reload from the store only need one wakeup per ready batch.
pub(crate) async fn observe_device_batches<F: Future<Output = Result<(), DbError>>>(
    reader: EnrolledDeviceEventReader,
    observer: &str,
    signal: &Notify,
    refresh: impl FnMut() -> F,
) {
    observe_device_changes(reader, observer, signal, |_| None::<std::future::Ready<()>>, refresh)
        .await;
}

/// LAN services handle individual changes while current. A missed event or
/// failed read forces a full snapshot, regardless of subsequent events.
pub(crate) async fn observe_device_changes<
    U: Future<Output = ()>,
    F: Future<Output = Result<(), DbError>>,
>(
    mut reader: EnrolledDeviceEventReader,
    observer: &str,
    signal: &Notify,
    mut incremental: impl FnMut(EnrolledDeviceEvent) -> Option<U>,
    mut refresh: impl FnMut() -> F,
) {
    let mut pending = PendingResync::default();
    loop {
        let missed = tokio::select! {
            biased;
            _ = pending.retry(), if pending.is_pending() => 0,
            _ = signal.notified(), if !pending.is_pending() => 0,
            event = reader.recv() => match event {
                Err(RecvError::Closed) => break,
                _ if pending.is_pending() => continue,
                Ok(event) => {
                    if let Some(update) = incremental(event) {
                        update.await;
                        continue;
                    }
                    0
                }
                Err(RecvError::Lagged(n)) => n,
            }
        };
        drain_device_events(&mut reader, observer, missed);
        pending.record(observer, refresh().await);
    }
}

/// Read all LANs together so a failed read cannot apply just one side of a move.
pub(crate) async fn load_lan_bindings(
    store: &EnrolledDeviceRepository,
) -> Result<HashMap<Uuid, Vec<EnrolledDevice>>, DbError> {
    let mut by_lan = HashMap::<_, Vec<_>>::new();
    for device in store.list().await? {
        if let Some(lan) = device.lan_network_id {
            by_lan.entry(lan).or_default().push(device);
        }
    }
    Ok(by_lan)
}

/// Drain *before* querying so changes committed during the read stay queued.
/// The hub reader only exposes recv(), which is cancellation safe.
fn drain_device_events(reader: &mut EnrolledDeviceEventReader, observer: &str, mut missed: u64) {
    while let Some(event) = reader.recv().now_or_never() {
        match event {
            Ok(_) => {}
            Err(RecvError::Lagged(n)) => missed += n,
            Err(RecvError::Closed) => break,
        }
    }
    if missed > 0 {
        tracing::warn!(observer, missed, "missed enrolled device changes, resyncing");
    }
}

#[derive(Clone)]
pub struct EnrolledDeviceService {
    store: EnrolledDeviceRepository,
    tags: DeviceTagRepository,
    dhcp_repo: DHCPv4ServerRepository,
    device_sender: EnrolledDeviceEventSender,
}

impl EnrolledDeviceService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        device_sender: EnrolledDeviceEventSender,
    ) -> Self {
        let store = store_provider.enrolled_device_store();
        let dhcp_repo = store_provider.dhcp_v4_server_store();
        Self {
            store,
            tags: store_provider.device_tag_store(),
            dhcp_repo,
            device_sender,
        }
    }

    pub async fn list_tags(&self) -> Result<Vec<DeviceTag>, DbError> {
        self.tags.list().await
    }

    pub async fn get_tag(&self, id: Uuid) -> Result<DeviceTag, DbError> {
        self.tags
            .find_by_id(id)
            .await?
            .ok_or_else(|| DbError::Validation(EnrolledDeviceConfigError::TagNotFound(id).into()))
    }

    pub async fn create_tag(&self, tag: DeviceTag) -> Result<DeviceTag, DbError> {
        Ok(self.tags.insert(tag).await?.new)
    }

    pub async fn update_tag(&self, tag: DeviceTag) -> Result<DeviceTag, DbError> {
        Ok(self.tags.update(tag).await?.new)
    }

    pub async fn delete_tag(&self, id: Uuid) -> Result<(), DbError> {
        self.tags.delete_and_get(id).await?;
        Ok(())
    }

    pub async fn validate_ip_range(
        &self,
        lan_network_id: Uuid,
        ipv4_str: String,
    ) -> Result<bool, EnrolledDeviceError> {
        let ipv4 = ipv4_str
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| EnrolledDeviceConfigError::InvalidIpv4 { ipv4: ipv4_str })?;

        let ip_u32 = u32::from(ipv4);
        Ok(self.dhcp_repo.is_ip_in_subnet(lan_network_id, ip_u32).await?)
    }

    pub async fn find_out_of_range_bindings(
        &self,
        lan_network_id: Uuid,
        server_ip: std::net::Ipv4Addr,
        mask: u8,
    ) -> Result<Vec<EnrolledDevice>, EnrolledDeviceError> {
        Ok(self.store.find_out_of_range_bindings(lan_network_id, server_ip, mask).await?)
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for EnrolledDeviceService {
    type Id = Uuid;
    type Config = EnrolledDevice;
    type Store = EnrolledDeviceRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    async fn notify_changed(&self, changes: Vec<Change<Self::Config>>) {
        for change in changes {
            if change.old.as_ref().is_some_and(|old| old.same_runtime_config(&change.new)) {
                continue;
            }
            let _ = self
                .device_sender
                .send(EnrolledDeviceEvent::Updated { old: change.old, new: change.new })
                .await;
        }
    }

    async fn notify_deleted(&self, old: Self::Config) {
        let _ = self.device_sender.send(EnrolledDeviceEvent::Deleted { old }).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_service::observer_test_support::burst;
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn closed_device_channel_stops_pending_retry_even_after_another_burst() {
        let (tx, rx) = burst(1);
        let signal = Notify::new();
        let mut attempts = 0;
        let observer = observe_device_batches(rx, "test", &signal, || {
            attempts += 1;
            std::future::ready(Err(DbError::database_msg("unavailable")))
        });
        let mut observer = Box::pin(observer);
        assert!(futures::poll!(&mut observer).is_pending());
        tx.send(EnrolledDeviceEvent::Deleted {
            old: crate::config_service::observer_test_support::device(10, None),
        })
        .unwrap();
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_millis(1), observer).await.unwrap();
        assert_eq!(attempts, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_read_after_lag_retries_without_another_device_event() {
        let (tx, rx) = burst(129);
        let signal = Notify::new();
        let mut attempts = vec![];
        let start = Instant::now();
        let mut sender = Some(tx);
        observe_device_batches(rx, "test", &signal, || {
            attempts.push(start.elapsed().as_millis());
            if attempts.len() < 9 {
                return std::future::ready(Err(DbError::database_msg("temporarily unavailable")));
            }
            drop(sender.take());
            std::future::ready(Ok(()))
        })
        .await;
        assert_eq!(attempts, [0, 100, 300, 700, 1500, 3100, 6300, 11300, 16300]);
    }
}
