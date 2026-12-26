use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use landscape_common::LAND_ARP_SCAN_INTERVAL;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
use landscape_common::event::hub::{
    LanDiscoveryEvent, LanDiscoveryEventSender, LanDiscoverySource,
};
use landscape_common::route::LanRouteInfo;
use landscape_common::route::LanRouteMode;
use landscape_common::service::ServiceHandle;
use landscape_common::service::ServiceStatus;
use landscape_common::service::controller::ConfigStoreServiceController;
use landscape_common::service::manager::{ServiceKeyProvider, ServiceManager, ServiceStarterTrait};
use landscape_database::dhcp_v4_server::repository::DHCPv4ServerRepository;
use landscape_database::enrolled_device::repository::EnrolledDeviceRepository;
use landscape_database::provider::LandscapeDBServiceProvider;
use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use arc_swap::{ArcSwap, ArcSwapOption};
use landscape_common::system::config::{DohRuntimeConfig, LanHostnameRuntimeConfig};

use crate::LandscapeSingleIpInfo;
use crate::config_service::{
    enrolled_device_service::{load_lan_bindings, observe_device_changes},
    init_lan_services,
};
use crate::get_iface_by_name;
use crate::lan_service::lan_dhcp4_server::server::{DHCPv4Server, DhcpV4DnrRuntimeContext};
use crate::lan_service::lan_dhcp4_server::status::{DhcpV4AssignStatus, StaticBindingEntry};
use crate::netlink::lan_switch::lan_gateway_mac;
use crate::sys_service::route::IpRouteService;
use landscape_common::domain::lan::mac_binding::MacBindingDataplane;
use landscape_common::event::hub::{
    EnrolledDeviceEvent, EnrolledDeviceEventReader, IPv4AssignEventSender,
};
use landscape_core::cert::SharedSniResolver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IfaceIpv4Cleanup {
    addr: Ipv4Addr,
    prefix: u8,
}

impl IfaceIpv4Cleanup {
    fn from_dhcp_v4_config(config: &DHCPv4ServiceConfig) -> Self {
        Self {
            addr: config.config.server_ip_addr,
            prefix: config.config.network_mask,
        }
    }

    fn matches(&self, addr: &LandscapeSingleIpInfo) -> bool {
        matches!(addr.address, IpAddr::V4(ipv4) if ipv4 == self.addr)
            && addr.prefix_len == self.prefix
    }

    fn delete_args(&self, iface_name: &str) -> Vec<String> {
        vec![
            "addr".to_string(),
            "del".to_string(),
            format!("{}/{}", self.addr, self.prefix),
            "dev".to_string(),
            iface_name.to_string(),
        ]
    }
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct DHCPv4ServerStarter {
    pub iface_status_map: Arc<RwLock<HashMap<String, Arc<Mutex<DhcpV4AssignStatus>>>>>,
    binding_resync: Arc<Notify>,
    route_service: IpRouteService,
    db_provider: LandscapeDBServiceProvider,
    api_tls_resolver: SharedSniResolver,
    advertised_doh: Arc<ArcSwapOption<DohRuntimeConfig>>,
    /// Live LAN suffix, advertised as DHCP option 15/119.
    lan_domain_state: Arc<ArcSwap<LanHostnameRuntimeConfig>>,
    ipv4_assign_sender: IPv4AssignEventSender,
    /// Feeds ARP scan observations into the LAN device directory.
    lan_discovery_sender: LanDiscoveryEventSender,
    mac_binding: Arc<dyn MacBindingDataplane>,
}

impl DHCPv4ServerStarter {
    #[allow(clippy::too_many_arguments)] // 服务依赖逐项注入，与 manager 构造器一致
    pub fn new(
        route_service: IpRouteService,
        db_provider: LandscapeDBServiceProvider,
        api_tls_resolver: SharedSniResolver,
        advertised_doh: Arc<ArcSwapOption<DohRuntimeConfig>>,
        lan_domain_state: Arc<ArcSwap<LanHostnameRuntimeConfig>>,
        ipv4_assign_sender: IPv4AssignEventSender,
        lan_discovery_sender: LanDiscoveryEventSender,
        mac_binding: Arc<dyn MacBindingDataplane>,
    ) -> DHCPv4ServerStarter {
        DHCPv4ServerStarter {
            route_service,
            db_provider,
            api_tls_resolver,
            advertised_doh,
            lan_domain_state,
            iface_status_map: Arc::new(RwLock::new(HashMap::new())),
            binding_resync: Arc::default(),
            ipv4_assign_sender,
            lan_discovery_sender,
            mac_binding,
        }
    }
}

#[async_trait::async_trait]
impl ServiceStarterTrait for DHCPv4ServerStarter {
    type Config = DHCPv4ServiceConfig;

    async fn start(&self, config: DHCPv4ServiceConfig) -> ServiceHandle {
        let service_status = ServiceHandle::new();
        let Ok(lan) =
            self.db_provider.lan_network_store().resolve_interface(config.lan_network_id).await
        else {
            tracing::warn!(network = %config.lan_network_id, "LAN network unavailable");
            service_status.just_change_status(ServiceStatus::Staring);
            service_status.just_change_status(ServiceStatus::Failed);
            return service_status;
        };
        let iface_name = lan.iface_name;
        let vid = lan.vid;

        if !config.enable {
            self.route_service.remove_ipv4_lan_route(&iface_name).await;
            // 契约:禁用汇报 Disabled(CleanStop),允许持久化
            service_status.just_change_status(ServiceStatus::Disabled);
            return service_status;
        }

        if let Some(iface) = get_iface_by_name(&iface_name).await {
            service_status.just_change_status(ServiceStatus::Staring);
            // The service manager also starts saved services independently of LAN reconciliation.
            let Some(iface_mac) = lan_gateway_mac(&iface.dev_type, iface.mac) else {
                tracing::error!(iface_name, "DHCPv4 requires a valid Ethernet MAC");
                service_status.just_change_status(ServiceStatus::Failed);
                return service_status;
            };
            let info = LanRouteInfo {
                vid: (vid != 0).then_some(vid),
                ifindex: iface.index,
                iface_name: iface_name.clone(),
                mac: Some(iface_mac),
                iface_ip: std::net::IpAddr::V4(config.config.server_ip_addr),
                prefix: config.config.network_mask,
                mode: LanRouteMode::Reachable,
            };
            self.route_service.insert_ipv4_lan_route(&iface_name, info).await;

            let bindings = self
                .db_provider
                .enrolled_device_store()
                .find_dhcp_bindings(
                    config.lan_network_id,
                    config.config.server_ip_addr,
                    config.config.network_mask,
                )
                .await;
            let retry_bindings = bindings.is_err();
            let bindings = bindings.unwrap_or_else(|error| {
                tracing::error!(%error, "failed to read initial DHCPv4 bindings, scheduling resync");
                Vec::new()
            });

            let store_key = config.service_key();

            let status = DhcpV4AssignStatus::from_config_and_devices(&config.config, bindings);
            let status_arc = Arc::new(Mutex::new(status));
            {
                self.iface_status_map.write().await.insert(store_key.clone(), status_arc.clone());
            }

            if retry_bindings {
                self.binding_resync.notify_one();
            }

            let svc_status = service_status.clone();
            let stop_dhcp_server = CancellationToken::new();
            let stop_dhcp_server_child = stop_dhcp_server.child_token();
            let server_addr = config.config.server_ip_addr;
            let network_mask = config.config.network_mask;
            let iface_ifindex = iface.index;
            let dnr_context = Some(DhcpV4DnrRuntimeContext {
                local_domains: self.api_tls_resolver.advertised_domains_state(),
                endpoint: self.advertised_doh.clone(),
            });
            let dhcp_server = DHCPv4Server::new(
                config.config.clone(),
                dnr_context,
                Some(self.lan_domain_state.clone()),
                status_arc,
                iface_name.clone(),
            );
            let ipv4_sender = self.ipv4_assign_sender.clone();
            let mac_binding = self.mac_binding.clone();
            let server_spawn_status = service_status.clone();
            server_spawn_status.spawn_task(
                task_label::task::DHCP_V4_SERVICE_OBSERVER,
                async move {
                    crate::lan_service::lan_dhcp4_server::server::dhcp_v4_server(
                        iface_name,
                        iface_ifindex,
                        Some(iface_mac),
                        server_addr,
                        network_mask,
                        dhcp_server,
                        svc_status,
                        ipv4_sender,
                        mac_binding,
                    )
                    .await;
                    stop_dhcp_server.cancel();
                },
            );

            {
                // start arp scan
                let scan_iface_name = iface.iface_name.clone();
                let lan_discovery_sender = self.lan_discovery_sender.clone();

                let arp_spawn_status = service_status.clone();
                arp_spawn_status.spawn_task(
                    task_label::task::DHCP_V4_SERVICE_OBSERVER,
                    async move {
                        let mut scan_interval =
                            tokio::time::interval(Duration::from_millis(LAND_ARP_SCAN_INTERVAL));
                        loop {
                            tokio::select! {
                                _ = stop_dhcp_server_child.cancelled() => {
                                    break;
                                }
                                _ = scan_interval.tick() => {
                                    // The interface MAC and ifindex can change while the service is
                                    // running (e.g. the bridge picks the lowest MAC of its ports, so
                                    // adding/removing a bridge port changes the bridge MAC). Re-read
                                    // them before every scan, otherwise the scan keeps announcing a
                                    // stale MAC as the owner of `server_addr` and poisons the ARP
                                    // caches of all LAN clients.
                                    let Some(current) = get_iface_by_name(&scan_iface_name).await else {
                                        tracing::warn!(
                                            "Interface {} not found, skip ARP scan",
                                            scan_iface_name
                                        );
                                        continue;
                                    };
                                    let Some(current_mac) = lan_gateway_mac(&current.dev_type, current.mac) else {
                                        continue;
                                    };
                                    let result = crate::arp::scan::scan_ip_info(
                                        current.index,
                                        current_mac,
                                        server_addr,
                                        network_mask,
                                    ).await;

                                    // Feed the LAN device directory (best effort;
                                    // a full scan round is a burst and the directory
                                    // coalesces it behind its debounce). The per-IP
                                    // liveness trail lives in the directory entries.
                                    for item in &result {
                                        let _ = lan_discovery_sender.try_send(LanDiscoveryEvent {
                                            iface_name: scan_iface_name.clone(),
                                            mac: Some(item.mac),
                                            ip: IpAddr::V4(item.ip),
                                            source: LanDiscoverySource::Arp,
                                        });
                                    }
                                }
                            }
                        }

                        tracing::info!("DHCPv4 Server ARP scan stop");
                    },
                );
            }
        } else {
            tracing::error!("Interface {} not found", iface_name);
            service_status.just_change_status(ServiceStatus::Staring);
            service_status.just_change_status(ServiceStatus::Failed);
        }

        service_status
    }
}

#[derive(Clone)]
pub struct DHCPv4ServerManagerService {
    service: ServiceManager<DHCPv4ServerStarter>,
    store: DHCPv4ServerRepository,
    server_starter: DHCPv4ServerStarter,
}

#[async_trait::async_trait]
impl ConfigStoreController for DHCPv4ServerManagerService {
    type Id = uuid::Uuid;

    type Config = DHCPv4ServiceConfig;

    type Store = DHCPv4ServerRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::domain::lan::dhcpv4::DhcpConfigError::ConfigNotFound {
            id: id.to_string(),
        }
        .into()
    }

    /// 删除服务时同步清理 starter 插入的 LAN 路由(原 legacy delete override 语义)。
    async fn notify_deleted(&self, old: Self::Config) {
        if let Ok(name) = self
            .server_starter
            .db_provider
            .lan_network_store()
            .iface_for_network(old.lan_network_id)
            .await
        {
            self.server_starter.route_service.remove_ipv4_lan_route(&name).await;
        }
    }
}

impl ConfigStoreServiceController for DHCPv4ServerManagerService {
    type H = DHCPv4ServerStarter;

    fn get_service(&self) -> &ServiceManager<Self::H> {
        &self.service
    }
}

impl DHCPv4ServerManagerService {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        route_service: IpRouteService,
        store_service: LandscapeDBServiceProvider,
        api_tls_resolver: SharedSniResolver,
        advertised_doh: Arc<ArcSwapOption<DohRuntimeConfig>>,
        lan_domain_state: Arc<ArcSwap<LanHostnameRuntimeConfig>>,
        ipv4_assign_sender: IPv4AssignEventSender,
        lan_discovery_sender: LanDiscoveryEventSender,
        device_reader: EnrolledDeviceEventReader,
        mac_binding: Arc<dyn MacBindingDataplane>,
    ) -> Result<Self, DbError> {
        let store = store_service.dhcp_v4_server_store();
        let server_starter = DHCPv4ServerStarter::new(
            route_service,
            store_service.clone(),
            api_tls_resolver,
            advertised_doh,
            lan_domain_state,
            ipv4_assign_sender,
            lan_discovery_sender,
            mac_binding,
        );
        let service = init_lan_services(
            task_label::task::DHCP_V4_SERVICE_OBSERVER,
            server_starter.clone(),
            || store.list(),
        )
        .await?;

        spawn_task(
            task_label::task::DHCP_V4_SERVICE_OBSERVER,
            observe_bindings(
                device_reader,
                server_starter.iface_status_map.clone(),
                store_service.enrolled_device_store(),
                server_starter.binding_resync.clone(),
            ),
        );

        Ok(Self { service, store, server_starter })
    }

    /// The network and its legacy name have already been deleted in one transaction.
    pub async fn stop_deleted_network(
        &self,
        id: uuid::Uuid,
        iface_name: &str,
        config: Option<&DHCPv4ServiceConfig>,
    ) {
        let key = id.to_string();
        self.service.stop_service(key.clone()).await;
        let active = self.server_starter.iface_status_map.write().await.remove(&key);
        let Some(config) = config else { return };
        self.server_starter.route_service.remove_ipv4_lan_route(iface_name).await;
        if !config.enable || active.is_none() {
            return;
        }
        let cleanup = IfaceIpv4Cleanup::from_dhcp_v4_config(config);
        let has_addr = crate::addresses_by_iface_name(iface_name.to_owned())
            .await
            .into_iter()
            .any(|addr| cleanup.matches(&addr));

        if !has_addr {
            return;
        }

        let args = cleanup.delete_args(iface_name);
        match Command::new("ip").args(&args).output() {
            Ok(output) if output.status.success() => {
                tracing::info!(
                    "Removed lingering DHCPv4 address {}/{} from {} during LAN deletion",
                    cleanup.addr,
                    cleanup.prefix,
                    iface_name
                );
            }
            Ok(output) => {
                tracing::warn!(
                    "Failed to remove lingering DHCPv4 address {}/{} from {}: {}",
                    cleanup.addr,
                    cleanup.prefix,
                    iface_name,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Err(error) => {
                tracing::warn!(
                    "Failed to spawn ip addr cleanup for {}/{} on {}: {error}",
                    cleanup.addr,
                    cleanup.prefix,
                    iface_name
                );
            }
        }
    }
}

type DhcpStatuses = RwLock<HashMap<String, Arc<Mutex<DhcpV4AssignStatus>>>>;

async fn observe_bindings(
    device_reader: EnrolledDeviceEventReader,
    status_map: Arc<DhcpStatuses>,
    store: EnrolledDeviceRepository,
    signal: Arc<Notify>,
) {
    let status_map = &*status_map;
    observe_device_changes(
        device_reader,
        task_label::task::DHCP_V4_SERVICE_OBSERVER,
        &signal,
        |event| {
            Some(async move {
                let (old, new) = match &event {
                    EnrolledDeviceEvent::Updated { old: Some(old), new }
                        if old.same_dhcpv4_binding(new) =>
                    {
                        return;
                    }
                    EnrolledDeviceEvent::Updated { old, new } => (old.as_ref(), Some(new)),
                    EnrolledDeviceEvent::Deleted { old } => (Some(old), None),
                };
                let guard = status_map.read().await;
                if let Some(device) = old
                    && let Some(id) = device.lan_network_id
                    && let Some(status) = guard.get(&id.to_string())
                {
                    status.lock().unwrap().remove_binding(&device.mac);
                }
                if let Some(device) = new
                    && let Some(id) = device.lan_network_id
                    && let Some(status) = guard.get(&id.to_string())
                    && let Some(entry) = StaticBindingEntry::from_enrolled(device)
                {
                    status.lock().unwrap().add_or_update_binding(device.mac, entry);
                }
            })
        },
        || resync_bindings(status_map, &store),
    )
    .await;
}

async fn resync_bindings(
    status_map: &DhcpStatuses,
    store: &EnrolledDeviceRepository,
) -> Result<(), DbError> {
    let servers = status_map.read().await.clone();
    let mut devices = load_lan_bindings(store).await?;
    for (key, status) in servers {
        let Ok(id) = Uuid::parse_str(&key) else { continue };
        let active = status_map.read().await;
        if !active.get(&key).is_some_and(|current| Arc::ptr_eq(current, &status)) {
            continue;
        }
        let mut status = status.lock().unwrap();
        let bindings: HashMap<_, _> = devices
            .remove(&id)
            .unwrap_or_default()
            .iter()
            .filter(|d| d.ipv4.is_some_and(|ip| status.ip_range_start.contains(&ip)))
            .filter_map(|d| StaticBindingEntry::from_enrolled(d).map(|entry| (d.mac, entry)))
            .collect();
        // Release stale reservations first, including both sides of an IP swap.
        // Keep dynamic leases and unchanged offers intact.
        let stale: Vec<_> = status
            .static_bindings
            .iter()
            .filter(|(mac, old)| bindings.get(mac) != Some(*old))
            .map(|(mac, _)| *mac)
            .collect();
        for mac in stale {
            status.remove_binding(&mac);
        }
        for (mac, binding) in bindings {
            if !status.static_bindings.contains_key(&mac) {
                status.add_or_update_binding(mac, binding);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dhcp_observer_resyncs_static_bindings_after_lag_without_losing_dynamic_leases() {
        use crate::config_service::observer_test_support::*;
        use landscape_common::database::store::InternalConfigStore;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let lan = network(&db, 1).await;
        let store = db.enrolled_device_store();
        let client = device(10, Some(lan));
        let stale = device(11, Some(lan));
        let mut outside = device(12, Some(lan));
        outside.ipv4 = Some("192.168.6.12".parse().unwrap());
        store.insert_unchecked(client.clone()).await.unwrap();
        store.insert_unchecked(outside).await.unwrap();
        store.insert_unchecked(device(13, Some(network(&db, 2).await))).await.unwrap();

        let mut state = DhcpV4AssignStatus::from_config_and_devices(
            &DHCPv4ServiceConfig::new(lan).config,
            vec![stale.clone()],
        );
        let dynamic = device(14, None).mac;
        let lease = state.offer_ip(&dynamic, None).unwrap();
        let status = Arc::new(Mutex::new(state));
        let servers = Arc::new(RwLock::new(HashMap::from([(lan.to_string(), status.clone())])));
        let (tx, rx) = burst(129);
        let task = retry_lagged_read(&store, "enrolled_devices", |conn| {
            observe_bindings(rx, servers, EnrolledDeviceRepository::new(conn), Arc::default())
        })
        .await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !status.lock().unwrap().static_bindings.contains_key(&client.mac) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        {
            let state = status.lock().unwrap();
            assert_eq!(state.static_bindings.len(), 1);
            assert_eq!(state.static_bindings[&client.mac].device_id, Some(client.id));
            assert!(!state.ip_owner.contains_key(&stale.ipv4.unwrap()));
            assert_eq!(state.offered_ip[&dynamic].ip, lease);
        }

        store.delete_and_get(client.id).await.unwrap();
        tx.send(EnrolledDeviceEvent::Deleted { old: client }).unwrap();
        drop(tx);
        task.await.unwrap();
        assert!(status.lock().unwrap().static_bindings.is_empty());
    }

    #[test]
    fn iface_ipv4_cleanup_uses_dhcp_server_addr_and_mask() {
        let cleanup =
            IfaceIpv4Cleanup::from_dhcp_v4_config(&DHCPv4ServiceConfig::new(uuid::Uuid::new_v4()));

        assert_eq!(cleanup.addr, Ipv4Addr::new(192, 168, 5, 1));
        assert_eq!(cleanup.prefix, 24);
    }

    #[test]
    fn iface_ipv4_cleanup_matches_only_exact_ipv4_and_prefix() {
        let cleanup = IfaceIpv4Cleanup { addr: Ipv4Addr::new(192, 168, 5, 1), prefix: 24 };
        let exact = LandscapeSingleIpInfo {
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 5, 1)),
            is_permanent: true,
            prefix_len: 24,
            ifindex: 7,
        };
        let wrong_prefix = LandscapeSingleIpInfo { prefix_len: 16, ..exact.clone() };
        let wrong_ip = LandscapeSingleIpInfo {
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 5, 2)),
            ..exact.clone()
        };

        assert!(cleanup.matches(&exact));
        assert!(!cleanup.matches(&wrong_prefix));
        assert!(!cleanup.matches(&wrong_ip));
    }

    #[test]
    fn iface_ipv4_cleanup_builds_delete_args() {
        let cleanup = IfaceIpv4Cleanup { addr: Ipv4Addr::new(10, 0, 0, 1), prefix: 24 };

        assert_eq!(
            cleanup.delete_args("br_lan"),
            vec![
                "addr".to_string(),
                "del".to_string(),
                "10.0.0.1/24".to_string(),
                "dev".to_string(),
                "br_lan".to_string(),
            ]
        );
    }
}
