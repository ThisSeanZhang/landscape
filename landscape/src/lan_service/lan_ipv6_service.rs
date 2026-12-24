use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::domain::lan::ipv6::dataplane::Ip6DaoFilterDataplane;
use landscape_common::domain::lan::ipv6::{IPv6ServiceMode, LanIPv6ServiceConfigV2};
use landscape_common::event::hub::{
    EnrolledDeviceEvent, EnrolledDeviceEventReader, IAPrefixEvent, IAPrefixEventReader,
    IPv6AssignEvent, IPv6AssignEventSender, IPv6AssignInfo,
};
use landscape_common::net::MacAddr;
use landscape_common::service::controller::ConfigStoreServiceController;
use landscape_common::service::manager::ServiceManager;
use landscape_common::service::manager::ServiceStarterTrait;
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_core::pd_prefix::IAPrefixMap;
use landscape_database::enrolled_device::repository::EnrolledDeviceRepository;
use landscape_database::lan_ipv6_v2::repository::LanIPv6V2ServiceRepository;
use landscape_database::lan_network::repository::LanNetworkRepository;
use landscape_database::provider::LandscapeDBServiceProvider;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, broadcast::error::RecvError, mpsc, watch};
use uuid::Uuid;

use super::lan_ipv6_server::{Ipv6LanReplyParams, Ipv6ServerStatus, server::start_ipv6_lan_server};
use crate::config_service::{
    enrolled_device_service::{load_lan_bindings, observe_device_changes},
    init_lan_services,
};
use crate::get_iface_by_name;
use crate::netlink::lan_switch::lan_gateway_mac;
use crate::sys_service::route::IpRouteService;
use dashmap::DashMap;
use landscape_common::domain::lan::mac_binding::MacBindingDataplane;

use landscape_ebpf::chain::ip6_dao_event::{Ip6DaoEvent, Ip6DaoEventSource};

mod mac_link_map;
pub use self::mac_link_map::{MacLinkMapCache, start_periodic_scan};

#[derive(Clone)]
struct ActiveLanBindings {
    iface_name: String,
    devices: Arc<DashMap<MacAddr, Uuid>>,
    status: Arc<Mutex<Ipv6ServerStatus>>,
}

#[derive(Clone)]
pub struct LanIPv6Service {
    route_service: IpRouteService,
    prefix_map: IAPrefixMap,
    networks: LanNetworkRepository,
    enrolled_device_store: EnrolledDeviceRepository,
    ipv6_assign_sender: IPv6AssignEventSender,
    status_map: Arc<DashMap<Uuid, ActiveLanBindings>>,
    binding_resync: Arc<Notify>,
    per_iface_txs: Arc<DashMap<String, watch::Sender<()>>>,
    mac_link_map_cache: Arc<MacLinkMapCache>,
    mac_binding: Arc<dyn MacBindingDataplane>,
    /// Standalone DAD observer filter; `None` when the ringbuf consumer is
    /// not running (attaching the filter without a consumer is pure overhead).
    dao_filter: Option<Arc<dyn Ip6DaoFilterDataplane>>,
    /// Per-ifindex channel to the DAD learning consumer of each running server.
    dao_event_senders: Arc<DashMap<u32, mpsc::Sender<Ip6DaoEvent>>>,
}

impl LanIPv6Service {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        route_service: IpRouteService,
        prefix_map: IAPrefixMap,
        networks: LanNetworkRepository,
        enrolled_device_store: EnrolledDeviceRepository,
        ipv6_assign_sender: IPv6AssignEventSender,
        mac_link_map_cache: Arc<MacLinkMapCache>,
        mac_binding: Arc<dyn MacBindingDataplane>,
        dao_filter: Option<Arc<dyn Ip6DaoFilterDataplane>>,
    ) -> Self {
        Self {
            route_service,
            prefix_map,
            networks,
            enrolled_device_store,
            ipv6_assign_sender,
            status_map: Arc::new(DashMap::new()),
            binding_resync: Arc::default(),
            per_iface_txs: Arc::new(DashMap::new()),
            mac_link_map_cache,
            mac_binding,
            dao_filter,
            dao_event_senders: Arc::new(DashMap::new()),
        }
    }
}

/// Inner DAD dispatch loop: forwards events from `rx` to the per-iface
/// senders registered in `dao_event_senders`. Runs until the channel closes.
async fn run_dad_dispatcher(
    mut rx: mpsc::Receiver<Ip6DaoEvent>,
    dao_event_senders: Arc<DashMap<u32, mpsc::Sender<Ip6DaoEvent>>>,
) {
    while let Some(ev) = rx.recv().await {
        match dao_event_senders.get(&ev.ifindex) {
            Some(tx) => {
                if let Err(error) = tx.try_send(ev) {
                    tracing::debug!(
                        "LAN IPv6 server for ifindex {} {error:?}; dropping DAD event",
                        ev.ifindex
                    );
                }
            }
            None => {
                tracing::debug!(
                    "no LAN IPv6 server for ifindex {}; dropping DAD event",
                    ev.ifindex
                );
            }
        }
    }
}

/// Supervisor keeping the per-ifindex DAD dispatcher and the ringbuf consumer
/// alive: on task death it re-attaches a fresh channel / rebuilds the consumer.
async fn supervise_dad_dispatcher(
    source: Arc<Ip6DaoEventSource>,
    dao_event_senders: Arc<DashMap<u32, mpsc::Sender<Ip6DaoEvent>>>,
) {
    let shutdown = source.cancelled();
    loop {
        let (tx, rx) = mpsc::channel(256);
        source.attach_channel(tx);
        let senders = dao_event_senders.clone();
        let dispatch =
            spawn_task(task_label::task::EBPF_IP6_DAO_DISPATCHER, run_dad_dispatcher(rx, senders));
        let consumer_died = source.consumer_died_token();
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("ip6_dao_event dispatcher supervisor shutting down");
                break;
            }
            _ = consumer_died.cancelled() => {
                tracing::warn!(
                    "ip6_dao_event ringbuf consumer task exited; rebuilding with a fresh consumer"
                );
                if shutdown.is_cancelled() {
                    break;
                }
                if let Err(e) = source.restart_consumer() {
                    tracing::error!(
                        "failed to restart ip6_dao_event ringbuf consumer: {e}; retrying in 1s"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            result = dispatch => {
                match result {
                    Ok(()) => {
                        tracing::warn!(
                            "ip6_dao_event dispatcher stopped; restarting with a fresh channel"
                        );
                    }
                    Err(join) => {
                        tracing::error!("ip6_dao_event dispatcher panicked: {join}; restarting");
                    }
                }
                if shutdown.is_cancelled() {
                    break;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl ServiceStarterTrait for LanIPv6Service {
    type Config = LanIPv6ServiceConfigV2;

    async fn start(&self, config: LanIPv6ServiceConfigV2) -> ServiceHandle {
        let service_status = ServiceHandle::new();
        let Ok(lan) = self.networks.resolve_interface(config.lan_network_id).await else {
            tracing::warn!(network = %config.lan_network_id, "LAN network unavailable");
            service_status.just_change_status(ServiceStatus::Staring);
            service_status.just_change_status(ServiceStatus::Failed);
            return service_status;
        };
        let iface_name = lan.iface_name;
        let vid = lan.vid;
        if config.enable {
            service_status.just_change_status(ServiceStatus::Staring);

            let iface = match get_iface_by_name(&iface_name).await {
                Some(i) => i,
                None => {
                    tracing::error!("interface {} not found", iface_name);
                    service_status.just_change_status(ServiceStatus::Failed);
                    return service_status;
                }
            };

            let Some(mac_addr) = lan_gateway_mac(&iface.dev_type, iface.mac) else {
                tracing::error!(iface_name, "LAN IPv6 requires a valid Ethernet MAC");
                service_status.just_change_status(ServiceStatus::Failed);
                return service_status;
            };

            let na_config = config.config.dhcpv6.as_ref().and_then(|d| d.ia_na.clone());
            let pd_config = config.config.dhcpv6.as_ref().and_then(|d| d.ia_pd.clone());
            let devices =
                self.enrolled_device_store.find_ipv6_bindings(config.lan_network_id).await;
            let retry_bindings = devices.is_err();
            let devices = devices.unwrap_or_else(|error| {
                tracing::error!(%error, "failed to read initial LAN IPv6 bindings, scheduling resync");
                Vec::new()
            });

            let device_id_map = Arc::new(DashMap::new());
            for d in &devices {
                device_id_map.insert(d.mac, d.id);
            }

            // ── Mode handling ──
            let mode = config.config.mode;
            let dhcpv6_enabled = config.config.dhcpv6.as_ref().is_some_and(|c| c.enable);

            match mode {
                IPv6ServiceMode::Slaac => {
                    if dhcpv6_enabled {
                        tracing::warn!("Slaac mode selected but DHCPv6 enabled; disabling DHCPv6");
                    }
                }
                IPv6ServiceMode::Stateful | IPv6ServiceMode::SlaacDhcpv6 => {
                    if !dhcpv6_enabled {
                        tracing::error!("{:?} mode but DHCPv6 not enabled", mode);
                        service_status.just_change_status(ServiceStatus::Failed);
                        return service_status;
                    }
                }
            }

            // ── Reconfigure channel ──
            let (reconf_tx, reconf_rx) = mpsc::unbounded_channel();

            // ── Create status ──
            let status = Arc::new(Mutex::new(Ipv6ServerStatus::new(
                na_config.clone(),
                pd_config.clone(),
                devices,
                reconf_tx,
            )));
            // ── Reply params ──
            let preferred_lifetime = config.config.preferred_lifetime();
            let valid_lifetime = config.config.valid_lifetime();
            let icmp_ad_interval = config.config.icmp_ad_interval();

            let mut ra_flags_raw: u8 = config.config.ra_flag.into();
            let ra_autonomous = mode != IPv6ServiceMode::Stateful;
            // M flag: managed address configuration
            if mode == IPv6ServiceMode::Slaac {
                ra_flags_raw &= !0x80; // clear M flag
            } else {
                ra_flags_raw |= 0x80; // set M flag
            }

            let params = Ipv6LanReplyParams {
                preferred_lifetime,
                valid_lifetime,
                rdnss_lifetime: config.config.rdnss_lifetime(),
                ra_flags: ra_flags_raw,
                ra_autonomous,
                rdnss_link_local_only: config.config.rdnss_link_local_only,
            };

            // ── Prefix change notification channel ──
            let (prefix_tx, prefix_rx) = watch::channel(());
            self.per_iface_txs.insert(iface_name.clone(), prefix_tx.clone());
            let per_iface_txs = self.per_iface_txs.clone();
            let status_map = self.status_map.clone();
            let lan_id = config.lan_network_id;
            let active_devices = device_id_map.clone();

            // ── Store status ──
            self.status_map.insert(
                config.lan_network_id,
                ActiveLanBindings {
                    iface_name: iface_name.clone(),
                    devices: device_id_map.clone(),
                    status: status.clone(),
                },
            );

            if retry_bindings {
                self.binding_resync.notify_one();
            }

            // ── Spawn server ──
            let svc_status = service_status.clone();
            let ipv6_assign_sender = self.ipv6_assign_sender.clone();
            let route_service = self.route_service.clone();
            let prefix_groups = config.config.prefix_groups.clone();
            let prefix_map = self.prefix_map.clone();
            let mac_link_cache = self.mac_link_map_cache.clone();
            let mac_binding = self.mac_binding.clone();

            // ── Standalone DAD observer filter ──
            // Attached before the server task is spawned (the server sends its
            // first Router Advertisement immediately) so early DAD NS from
            // clients are observed. The guard moves into the task and detaches
            // when the service stops. Degraded (warn-only) on failure, same as
            // when the ringbuf consumer is not running.
            let dao_guard = match self.dao_filter.as_ref() {
                Some(filter) => match filter.install_tc_dao(iface.index) {
                    Ok(guard) => {
                        tracing::info!(
                            "tc_lan_dao attached on {} (ifindex {})",
                            iface_name,
                            iface.index
                        );
                        Some(guard)
                    }
                    Err(e) => {
                        tracing::warn!(
                            "tc_lan_dao attach failed on {}: {e}; SLAAC DAD learning degraded",
                            iface_name
                        );
                        None
                    }
                },
                None => {
                    tracing::warn!(
                        "DAD observer disabled on {}: ip6_dao_event ringbuf consumer not running",
                        iface_name
                    );
                    None
                }
            };

            // Bounded: the server consumer is rate-limited (32 probes/s with
            // a 1024-entry probe queue), so under a DAD NS flood the channel
            // drops events (best-effort) instead of growing without bound.
            let (dao_tx, dao_rx) = mpsc::channel(1024);
            self.dao_event_senders.insert(iface.index, dao_tx.clone());
            let dao_event_senders = self.dao_event_senders.clone();
            let ifindex = iface.index;
            let spawn_status = service_status.clone();
            spawn_status.spawn_task(task_label::task::LAN_IPV6_SERVICE_OBSERVER, async move {
                let _dao_guard = dao_guard;
                let _ = start_ipv6_lan_server(
                    ifindex,
                    vid,
                    iface_name.clone(),
                    mac_addr,
                    svc_status,
                    icmp_ad_interval,
                    &ipv6_assign_sender,
                    status,
                    mac_link_cache,
                    prefix_groups,
                    prefix_map,
                    prefix_rx,
                    params,
                    route_service,
                    device_id_map,
                    reconf_rx,
                    dao_rx,
                    mac_binding,
                )
                .await;
                // Only remove the channel we inserted. On a service restart a
                // newer server may have already replaced this ifindex's entry;
                // deleting it would close the new server's DAD channel.
                dao_event_senders.remove_if(&ifindex, |_, v| v.same_channel(&dao_tx));
                per_iface_txs.remove_if(&iface_name, |_, v| v.same_channel(&prefix_tx));
                status_map.remove_if(&lan_id, |_, v| Arc::ptr_eq(&v.devices, &active_devices));
            });
        } else {
            // 契约:禁用汇报 Disabled(CleanStop),允许持久化
            service_status.just_change_status(ServiceStatus::Disabled);
        }

        service_status
    }
}

#[derive(Clone)]
pub struct LanIPv6ManagerService {
    store: LanIPv6V2ServiceRepository,
    service: ServiceManager<LanIPv6Service>,
    #[allow(dead_code)]
    mac_link_map_cache: Arc<MacLinkMapCache>,
    /// Keeps the global DAD ringbuf consumer alive (Arc refcount only).
    #[allow(dead_code)]
    dao_event_source: Option<Arc<Ip6DaoEventSource>>,
}

#[async_trait::async_trait]
impl ConfigStoreController for LanIPv6ManagerService {
    type Id = uuid::Uuid;
    type Config = LanIPv6ServiceConfigV2;
    type Store = LanIPv6V2ServiceRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(_id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::database::ServiceConfigError::NotFound { service_name: "LAN IPv6" }
    }
}

impl ConfigStoreServiceController for LanIPv6ManagerService {
    type H = LanIPv6Service;

    fn get_service(&self) -> &ServiceManager<Self::H> {
        &self.service
    }
}

impl LanIPv6ManagerService {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        store_service: LandscapeDBServiceProvider,
        device_reader: EnrolledDeviceEventReader,
        prefix_update_tx: IAPrefixEventReader,
        route_service: IpRouteService,
        prefix_map: IAPrefixMap,
        ipv6_assign_sender: IPv6AssignEventSender,
        mac_binding: Arc<dyn MacBindingDataplane>,
        dao_event_source: Option<Arc<Ip6DaoEventSource>>,
        dao_filter: Arc<dyn Ip6DaoFilterDataplane>,
    ) -> Result<Self, DbError> {
        let store = store_service.lan_ipv6_v2_service_store();
        let enrolled_device_store = store_service.enrolled_device_store();
        let prefix_map_for_starter = prefix_map.clone();

        // Attach the DAD observer filter only when the ringbuf consumer is
        // running: without a consumer the filter burns per-packet parsing for
        // events nobody reads (the ringbuf silently drops them when full).
        let dao_filter = dao_event_source.clone().map(|_| dao_filter);

        let server_starter = LanIPv6Service::new(
            route_service,
            prefix_map_for_starter,
            store_service.lan_network_store(),
            enrolled_device_store,
            ipv6_assign_sender,
            Arc::new(MacLinkMapCache::new()),
            mac_binding,
            dao_filter,
        );

        let service = init_lan_services(
            task_label::task::LAN_IPV6_SERVICE_OBSERVER,
            server_starter.clone(),
            || store.list(),
        )
        .await?;
        Ok(Self::start_observers(
            store,
            service,
            server_starter,
            device_reader,
            prefix_update_tx,
            dao_event_source,
        ))
    }

    fn start_observers(
        store: LanIPv6V2ServiceRepository,
        service: ServiceManager<LanIPv6Service>,
        server_starter: LanIPv6Service,
        device_reader: EnrolledDeviceEventReader,
        prefix_update_tx: IAPrefixEventReader,
        dao_event_source: Option<Arc<Ip6DaoEventSource>>,
    ) -> Self {
        let mac_link_map_cache = server_starter.mac_link_map_cache.clone();
        start_periodic_scan(&mac_link_map_cache, 60);

        // ── Global DAD NS learning consumer ──
        // One process-wide ringbuf consumer, dispatching events by ifindex to
        // the per-iface server channels registered in `dao_event_senders`. A
        // supervisor keeps the dispatcher alive: if the dispatch task ever
        // dies, it attaches a fresh channel to the source and restarts.
        let dao_event_senders = server_starter.dao_event_senders.clone();
        if let Some(source) = dao_event_source.clone() {
            spawn_task(
                task_label::task::EBPF_IP6_DAO_DISPATCHER,
                supervise_dad_dispatcher(source, dao_event_senders),
            );
        }
        spawn_task(
            task_label::task::LAN_IPV6_SERVICE_OBSERVER,
            observe_lan_changes(
                device_reader,
                prefix_update_tx,
                server_starter.status_map,
                server_starter.per_iface_txs,
                server_starter.ipv6_assign_sender.downgrade(),
                server_starter.enrolled_device_store,
                server_starter.binding_resync,
            ),
        );

        Self {
            service,
            store,
            mac_link_map_cache,
            dao_event_source,
        }
    }
}

async fn observe_lan_changes(
    device_reader: EnrolledDeviceEventReader,
    mut prefix_reader: IAPrefixEventReader,
    status_map: Arc<DashMap<Uuid, ActiveLanBindings>>,
    per_iface_txs: Arc<DashMap<String, watch::Sender<()>>>,
    ipv6_assign_sender: mpsc::WeakSender<IPv6AssignEvent>,
    store: EnrolledDeviceRepository,
    signal: Arc<Notify>,
) {
    // Prefix delivery stays live during a database outage or a blocked binding flush.
    let prefixes = async {
        loop {
            match prefix_reader.recv().await {
                Ok(IAPrefixEvent::Updated { .. } | IAPrefixEvent::Expired { .. }) => {}
                Err(RecvError::Lagged(missed)) => {
                    tracing::warn!(missed, "missed prefix updates, notifying all LAN IPv6 servers");
                }
                Err(RecvError::Closed) => break,
            }
            for entry in per_iface_txs.iter() {
                let _ = entry.value().send(());
            }
        }
    };
    let status_map = &*status_map;
    let ipv6_assign_sender = &ipv6_assign_sender;
    let bindings = observe_device_changes(
        device_reader,
        task_label::task::LAN_IPV6_SERVICE_OBSERVER,
        &signal,
        |event| {
            Some(async move {
                let (old, new) = match event {
                    EnrolledDeviceEvent::Updated { old: Some(old), new }
                        if old.same_ipv6_binding(&new) =>
                    {
                        return;
                    }
                    EnrolledDeviceEvent::Updated { old, new } => (old, Some(new)),
                    EnrolledDeviceEvent::Deleted { old } => (Some(old), None),
                };
                for (device, add) in [(old, false), (new, true)] {
                    let Some(d) = device else { continue };
                    let Some(id) = d.lan_network_id else { continue };
                    let Some(active) = status_map.get(&id).map(|e| e.value().clone()) else {
                        continue;
                    };
                    {
                        let mut status = active.status.lock().await;
                        active.apply_binding(&mut status, d.mac, add.then_some(&d));
                    }
                    active.flush(id, d.mac, status_map, ipv6_assign_sender).await;
                }
            })
        },
        || resync_bindings(status_map, &store, ipv6_assign_sender),
    );
    tokio::join!(prefixes, bindings);
}

async fn resync_bindings(
    status_map: &DashMap<Uuid, ActiveLanBindings>,
    store: &EnrolledDeviceRepository,
    sender: &mpsc::WeakSender<IPv6AssignEvent>,
) -> Result<(), DbError> {
    let servers: Vec<_> = status_map.iter().map(|e| (*e.key(), e.value().clone())).collect();
    let mut devices = load_lan_bindings(store).await?;
    let owners: HashMap<_, _> = devices
        .iter()
        .flat_map(|(&id, clients)| clients.iter().map(move |d| (d.mac, id)))
        .collect();
    let mut additions = HashMap::new();
    let mut deletions = Vec::new();
    for (id, active) in &servers {
        if status_map.get(id).is_some_and(|s| Arc::ptr_eq(&s.status, &active.status)) {
            for (mac, added) in active.resync(devices.remove(id).unwrap_or_default()).await {
                if added {
                    additions.insert(mac, (*id, active));
                } else {
                    deletions.push((*id, active, mac));
                }
            }
        }
    }
    // A Flush replaces the entire MAC entry. Even an unchanged owner may
    // already have published its addresses during a restart before recovery.
    for (id, active, mac) in deletions {
        if active.flush(id, mac, status_map, sender).await
            && let Some(&owner) = owners.get(&mac)
        {
            additions.remove(&mac);
            ActiveLanBindings::flush_owner(owner, mac, status_map, sender).await;
        }
    }
    for (mac, (id, active)) in additions {
        active.flush(id, mac, status_map, sender).await;
    }
    Ok(())
}

impl ActiveLanBindings {
    // Only a flush needs a strong sender. Keeping one while waiting for hub
    // events or retrying a failed read would prevent both readers from closing.
    async fn reserve_flush(
        sender: &mpsc::WeakSender<IPv6AssignEvent>,
    ) -> Option<mpsc::OwnedPermit<IPv6AssignEvent>> {
        sender.upgrade()?.reserve_owned().await.ok()
    }

    async fn flush(
        &self,
        id: Uuid,
        mac: MacAddr,
        status_map: &DashMap<Uuid, ActiveLanBindings>,
        sender: &mpsc::WeakSender<IPv6AssignEvent>,
    ) -> bool {
        let Some(permit) = Self::reserve_flush(sender).await else { return false };
        let status = self.status.lock().await;
        let Some(current) = status_map.get(&id) else { return false };
        if !Arc::ptr_eq(&current.status, &self.status) {
            return false;
        }
        // Keep both guards through the synchronous enqueue. Neither a newer
        // lease/prefix nor a replacement server can overtake this snapshot.
        permit.send(current.flush_event(mac, &status));
        true
    }

    async fn flush_owner(
        id: Uuid,
        mac: MacAddr,
        status_map: &DashMap<Uuid, ActiveLanBindings>,
        sender: &mpsc::WeakSender<IPv6AssignEvent>,
    ) {
        let Some(permit) = Self::reserve_flush(sender).await else { return };
        // The owner can restart while either the queue or its status is busy.
        loop {
            let Some(status) = status_map.get(&id).map(|s| s.status.clone()) else { return };
            let snapshot = status.lock().await;
            let Some(current) = status_map.get(&id) else { return };
            if !Arc::ptr_eq(&current.status, &status) {
                continue;
            }
            if current.devices.contains_key(&mac) {
                permit.send(current.flush_event(mac, &snapshot));
            }
            return;
        }
    }

    fn flush_event(&self, mac: MacAddr, status: &Ipv6ServerStatus) -> IPv6AssignEvent {
        IPv6AssignEvent::Flush(IPv6AssignInfo {
            iface_name: self.iface_name.clone(),
            mac,
            ips: status.all_assigned_addrs_for_mac(&mac),
            device_id: self.devices.get(&mac).map(|id| *id),
        })
    }

    fn apply_binding(
        &self,
        status: &mut Ipv6ServerStatus,
        mac: MacAddr,
        device: Option<&EnrolledDevice>,
    ) {
        if let Some(d) = device {
            self.devices.insert(mac, d.id);
        } else {
            self.devices.remove(&mac);
        }
        let changes = status.update_device_binding(mac, device.and_then(|d| d.ipv6));
        status.trigger_reconfigure_for_changes(&changes);
    }

    async fn resync(&self, devices: Vec<EnrolledDevice>) -> Vec<(MacAddr, bool)> {
        let mut pending: HashMap<_, _> = devices.into_iter().map(|d| (d.mac, d)).collect();
        let mut status = self.status.lock().await;
        let existing: Vec<_> = self.devices.iter().map(|e| (*e.key(), *e.value())).collect();
        let mut events = Vec::new();
        // Release changed suffixes before reassigning them (including swaps).
        // Unchanged clients keep their leases and need no Reconfigure or Flush.
        for (mac, id) in existing {
            if let Some(d) = pending.get(&mac)
                && d.id == id
                && status.matches_static_binding(&mac, d.ipv6)
            {
                pending.remove(&mac);
                continue;
            }
            self.apply_binding(&mut status, mac, None);
            if !pending.contains_key(&mac) {
                events.push((mac, false));
            }
        }
        for (mac, device) in pending {
            self.apply_binding(&mut status, mac, Some(&device));
            events.push((mac, true));
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config_service::observer_test_support::*;
    use landscape_common::database::store::InternalConfigStore;
    use tokio::{sync::broadcast, time::timeout};

    const LIMIT: Duration = Duration::from_secs(5);

    fn server(name: &str, devices: Vec<EnrolledDevice>) -> ActiveLanBindings {
        ActiveLanBindings {
            iface_name: name.into(),
            devices: Arc::new(devices.iter().map(|d| (d.mac, d.id)).collect()),
            status: Arc::new(Mutex::new(Ipv6ServerStatus::new(
                None,
                None,
                devices,
                mpsc::unbounded_channel().0,
            ))),
        }
    }

    #[tokio::test]
    async fn recovery_restores_an_already_published_unchanged_owner_after_cross_lan_delete() {
        use landscape_common::event::hub::Ipv6AssignAddress;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let a = network(&db, 1).await;
        let b = network(&db, 2).await;
        let old = device(10, Some(a));
        let moved = EnrolledDevice { lan_network_id: Some(b), ..old.clone() };
        let store = db.enrolled_device_store();
        store.insert_unchecked(moved.clone()).await.unwrap();
        let restarted = server("b", vec![moved.clone()]);
        let v2 = "fd00:2::1234".parse().unwrap();
        restarted.status.lock().await.record_slaac_addr(moved.mac, v2);
        let servers = DashMap::from_iter([(a, server("a", vec![old])), (b, restarted.clone())]);
        let (tx, mut rx) = mpsc::channel(3);
        let sender = tx.downgrade();
        assert!(restarted.flush(b, moved.mac, &servers, &sender).await);
        timeout(LIMIT, resync_bindings(&servers, &store, &sender)).await.unwrap().unwrap();

        for (iface, device_id) in [("b", Some(moved.id)), ("a", None), ("b", Some(moved.id))] {
            let IPv6AssignEvent::Flush(info) = rx.try_recv().unwrap() else { panic!() };
            assert_eq!(info.mac, moved.mac);
            assert_eq!(info.iface_name, iface);
            assert_eq!(info.device_id, device_id);
            if iface == "b" {
                assert_eq!(info.ips, [Ipv6AssignAddress::slaac(v2)]);
            } else {
                assert!(info.ips.is_empty());
            }
        }
        assert!(rx.is_empty());
    }

    #[tokio::test]
    async fn delayed_recovery_flush_reads_current_addresses_and_skips_replaced_servers() {
        use landscape_common::event::hub::Ipv6AssignAddress;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let lan = network(&db, 1).await;
        let client = device(10, Some(lan));
        let store = db.enrolled_device_store();
        store.insert_unchecked(client.clone()).await.unwrap();
        let active = server("lan", vec![]);
        let servers = DashMap::from_iter([(lan, active.clone())]);
        let (tx, mut rx) = mpsc::channel(1);
        let sender = tx.downgrade();
        let newer = "fd00::feed".parse().unwrap();
        let update = IPv6AssignEvent::Allocated(IPv6AssignInfo {
            iface_name: "lan".into(),
            mac: client.mac,
            ips: vec![Ipv6AssignAddress::slaac(newer)],
            device_id: Some(client.id),
        });
        // Delay the recovery publication until a newer address is in the server.
        tx.try_send(update.clone()).unwrap();
        let mut recovery = std::pin::pin!(resync_bindings(&servers, &store, &sender));
        tokio::select! {
            _ = &mut recovery => panic!("the queue is full"),
            _ = timeout(LIMIT, async {
                while !active.devices.contains_key(&client.mac) {
                    tokio::task::yield_now().await;
                }
            }) => assert!(active.devices.contains_key(&client.mac)),
        }
        active.status.lock().await.record_slaac_addr(client.mac, newer);
        rx.recv().await.unwrap();
        timeout(LIMIT, recovery).await.unwrap().unwrap();
        let IPv6AssignEvent::Flush(info) = rx.try_recv().unwrap() else { panic!() };
        assert_eq!(info.ips, [Ipv6AssignAddress::slaac(newer)]);

        tx.try_send(update).unwrap();
        let mut old_flush = std::pin::pin!(active.flush(lan, client.mac, &servers, &sender));
        assert!(futures::poll!(&mut old_flush).is_pending());
        servers.insert(lan, server("replacement", vec![]));
        rx.recv().await.unwrap();
        old_flush.await;
        assert!(rx.is_empty());
    }

    #[tokio::test]
    async fn ipv6_observer_recovers_both_channels_and_keeps_prefixes_after_device_close() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.enrolled_device_store();
        let first = network(&db, 1).await;
        let second = network(&db, 2).await;
        let client = device(10, Some(first));
        let mut dynamic = device(12, Some(second));
        dynamic.ipv6 = None;
        store.insert_unchecked(client.clone()).await.unwrap();
        store.insert_unchecked(dynamic.clone()).await.unwrap();
        let stale = device(11, Some(first));
        let a = server("a", vec![stale.clone()]);
        let mut moved = client.clone();
        moved.lan_network_id = Some(second);
        let b = server("b", vec![moved]);
        let servers = Arc::new(DashMap::from_iter([(first, a.clone()), (second, b.clone())]));
        let (a_tx, mut a_rx) = watch::channel(());
        let (b_tx, mut b_rx) = watch::channel(());
        let ifaces = Arc::new(DashMap::from_iter([("a".into(), a_tx), ("b".into(), b_tx)]));
        let (prefix_tx, prefix_rx) = broadcast::channel(64);
        for _ in 0..129 {
            prefix_tx.send(IAPrefixEvent::Updated { link_id: first }).unwrap();
        }
        let (flush_tx, mut flush_rx) = mpsc::channel(8);
        let (tx, rx) = burst(129);
        let task = retry_lagged_read(&store, "enrolled_devices", |conn| {
            observe_lan_changes(
                rx,
                IAPrefixEventReader::new(prefix_rx),
                servers,
                ifaces,
                flush_tx.downgrade(),
                EnrolledDeviceRepository::new(conn),
                Arc::default(),
            )
        })
        .await;
        let mut flushed = HashMap::new();
        for _ in 0..4 {
            let Some(IPv6AssignEvent::Flush(info)) = timeout(LIMIT, flush_rx.recv()).await.unwrap()
            else {
                panic!("expected a binding flush");
            };
            if info.mac == client.mac && info.device_id.is_some() {
                assert_eq!(flushed.get(&client.mac), Some(&None), "old LAN must flush first");
            }
            flushed.insert(info.mac, info.device_id);
        }
        assert!(!b.devices.contains_key(&client.mac));
        assert_eq!(flushed[&stale.mac], None);
        assert_eq!(flushed[&client.mac], Some(client.id));
        assert_eq!(flushed[&dynamic.mac], Some(dynamic.id));
        assert!(!a.devices.contains_key(&stale.mac));
        assert!(a.status.lock().await.is_suffix_na_owned(10));
        assert!(!a.status.lock().await.is_suffix_na_owned(11));
        assert_eq!(*b.devices.get(&dynamic.mac).unwrap(), dynamic.id);
        drop(tx);
        timeout(LIMIT, a_rx.changed()).await.unwrap().unwrap();
        timeout(LIMIT, b_rx.changed()).await.unwrap().unwrap();
        prefix_tx.send(IAPrefixEvent::Expired { link_id: first }).unwrap();
        drop(prefix_tx);
        timeout(LIMIT, task).await.unwrap().unwrap();
        a_rx.changed().await.unwrap();
        b_rx.changed().await.unwrap();
    }

    #[tokio::test]
    async fn ipv6_observer_exits_on_hub_shutdown_while_retrying_failed_reads() {
        use landscape_common::event::hub::EventHub;
        use landscape_database::repository::Repository;
        use sea_orm::ConnectionTrait;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let mut conn = db.enrolled_device_store().db().clone();
        conn.execute_unprepared("DROP TABLE enrolled_devices").await.unwrap();
        let (tx, mut reads) = mpsc::unbounded_channel();
        conn.set_metric_callback(move |info| {
            let _ = tx.send(info.failed);
        });

        let hub = EventHub::new();
        let sender = hub.ipv6_sender();
        let events = hub.spawn();
        let signal = Arc::new(Notify::new());
        signal.notify_one();
        let task = tokio::spawn(observe_lan_changes(
            events.subscribe_device(),
            events.subscribe_ipv6_prefix(),
            Arc::default(),
            Arc::default(),
            sender.downgrade(),
            EnrolledDeviceRepository::new(conn),
            signal,
        ));

        // Wait for both the initial failure and a timer-driven retry.
        for _ in 0..2 {
            assert_eq!(timeout(LIMIT, reads.recv()).await.unwrap(), Some(true));
        }
        drop(events);
        drop(sender);
        timeout(Duration::from_secs(1), task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ipv6_observer_keeps_device_changes_after_prefix_close() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let id = Uuid::new_v4();
        let client = device(10, Some(id));
        let active = server("lan", vec![]);
        let (tx, rx) = burst(0);
        let (flush_tx, mut flush_rx) = mpsc::channel(2);
        let task = tokio::spawn(observe_lan_changes(
            rx,
            IAPrefixEventReader::new(broadcast::channel(1).1),
            Arc::new(DashMap::from_iter([(id, active.clone())])),
            Arc::new(DashMap::new()),
            flush_tx.downgrade(),
            db.enrolled_device_store(),
            Arc::default(),
        ));
        tokio::task::yield_now().await;
        tx.send(EnrolledDeviceEvent::Updated { old: None, new: client.clone() }).unwrap();
        timeout(LIMIT, flush_rx.recv()).await.unwrap().unwrap();
        assert_eq!(*active.devices.get(&client.mac).unwrap(), client.id);
        drop(tx);
        timeout(LIMIT, task).await.unwrap().unwrap();
    }

    fn sample_event(ifindex: u32, ip: u8) -> Ip6DaoEvent {
        Ip6DaoEvent { ifindex, ip: [ip; 16], mac: [1; 6], __pad: [0; 6] }
    }

    #[tokio::test]
    async fn dad_dispatcher_forwards_to_matching_ifindex() {
        let senders: Arc<DashMap<u32, mpsc::Sender<Ip6DaoEvent>>> = Arc::new(DashMap::new());
        let (tx, mut rx) = mpsc::channel(8);
        senders.insert(6, tx);
        let (in_tx, in_rx) = mpsc::channel(8);

        let dispatch = tokio::spawn(run_dad_dispatcher(in_rx, senders));
        in_tx.send(sample_event(6, 0xfd)).await.expect("send event");
        drop(in_tx);

        let got = rx.recv().await.expect("event forwarded to matching ifindex");
        assert_eq!(got.ifindex, 6);
        dispatch.await.expect("dispatcher exits when the input channel closes");
    }

    #[tokio::test]
    async fn dad_dispatcher_drops_unknown_ifindex() {
        let senders: Arc<DashMap<u32, mpsc::Sender<Ip6DaoEvent>>> = Arc::new(DashMap::new());
        let (in_tx, in_rx) = mpsc::channel(8);

        let dispatch = tokio::spawn(run_dad_dispatcher(in_rx, senders));
        in_tx.send(sample_event(99, 0xfd)).await.expect("send event");
        drop(in_tx);

        dispatch.await.expect("dispatcher exits when the input channel closes");
    }

    #[tokio::test]
    async fn dad_dispatcher_survives_closed_per_iface_channel() {
        // A per-iface receiver that died (service restart race) must not kill
        // the dispatch loop: later events for live ifindexes still arrive.
        let senders: Arc<DashMap<u32, mpsc::Sender<Ip6DaoEvent>>> = Arc::new(DashMap::new());
        let (dead_tx, _dead_rx) = mpsc::channel::<Ip6DaoEvent>(8);
        senders.insert(6, dead_tx);
        let (live_tx, mut live_rx) = mpsc::channel::<Ip6DaoEvent>(8);
        senders.insert(7, live_tx);
        let (in_tx, in_rx) = mpsc::channel(8);

        let dispatch = tokio::spawn(run_dad_dispatcher(in_rx, senders));
        in_tx.send(sample_event(6, 0xfd)).await.expect("send event to dead channel");
        in_tx.send(sample_event(7, 0xfe)).await.expect("send event to live channel");
        drop(in_tx);

        let got = live_rx.recv().await.expect("event after closed-channel send still forwarded");
        assert_eq!(got.ifindex, 7);
        dispatch.await.expect("dispatcher exits when the input channel closes");
    }
}
