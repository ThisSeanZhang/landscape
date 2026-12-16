use landscape_common::database::controller::ConfigStoreController;
use landscape_database::lan_network::repository::LanNetworkRepository;
use std::sync::Arc;

use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::lan::route::RouteLanServiceConfig;
use landscape_common::domain::lan::route::dataplane::LanRouteDataplane;
use landscape_common::event::hub::IfaceEventReader;
use landscape_common::{
    concurrency::{spawn_task, task_label},
    event::hub::iface::IfaceObserverAction,
    service::{
        ServiceHandle, ServiceStatus,
        controller::ConfigStoreServiceController,
        manager::{ServiceManager, ServiceStarterTrait},
    },
};
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::route_lan::repository::RouteLanServiceRepository;

use crate::get_iface_by_name;
use crate::sys_service::route::IpRouteService;

#[derive(Clone)]
#[allow(dead_code)]
pub struct RouteLanService {
    networks: LanNetworkRepository,
    route_service: IpRouteService,
    dataplane: Arc<dyn LanRouteDataplane>,
}

impl RouteLanService {
    pub fn new(
        networks: LanNetworkRepository,
        route_service: IpRouteService,
        dataplane: Arc<dyn LanRouteDataplane>,
    ) -> Self {
        RouteLanService { networks, route_service, dataplane }
    }
}

#[async_trait::async_trait]
impl ServiceStarterTrait for RouteLanService {
    type Config = RouteLanServiceConfig;

    async fn start(&self, config: RouteLanServiceConfig) -> ServiceHandle {
        let service_status = ServiceHandle::new();
        let Ok(iface_name) = self.networks.iface_for_network(config.lan_network_id).await else {
            tracing::warn!(network = %config.lan_network_id, "LAN network unavailable");
            service_status.just_change_status(ServiceStatus::Staring);
            service_status.just_change_status(ServiceStatus::Failed);
            return service_status;
        };

        if config.enable {
            if let Some(iface) = get_iface_by_name(&iface_name).await {
                let route_name = format!("{}-static", iface_name);
                let route_service = self.route_service.clone();
                let static_routes: Vec<_> = config
                    .static_routes
                    .into_iter()
                    .flat_map(|routes| routes.into_iter())
                    .map(|e2| e2.to_lan_info(iface.index, &iface.iface_name, iface.mac))
                    .collect();

                for info in static_routes {
                    route_service.insert_ipv4_lan_route(&route_name, info).await;
                }

                let dataplane = self.dataplane.clone();
                // 契约:返回前进入 Staring,任务内直接 Staring → Running/Failed
                service_status.just_change_status(ServiceStatus::Staring);
                let spawn_status = service_status.clone();
                let task_status = service_status.clone();
                spawn_status.spawn_task_with_resource(
                    task_label::task::ROUTE_LAN_RUN,
                    iface_name.clone(),
                    async move {
                        create_route_lan_service(
                            iface_name,
                            iface.index,
                            iface.has_eth_header(),
                            task_status,
                            dataplane,
                        )
                        .await;
                        route_service.remove_ipv4_lan_route(&route_name).await;
                    },
                );
            } else {
                tracing::error!("Interface {} not found", iface_name);
                service_status.just_change_status(ServiceStatus::Staring);
                service_status.just_change_status(ServiceStatus::Failed);
            }
        } else {
            service_status.just_change_status(ServiceStatus::Disabled);
        }

        service_status
    }
}

pub async fn create_route_lan_service(
    iface_name: String,
    ifindex: u32,
    has_eth_header: bool,
    service_status: ServiceHandle,
    dataplane: Arc<dyn LanRouteDataplane>,
) {
    tracing::info!("start route lan at ifindex: {ifindex}");
    dataplane.del_redirect_able(ifindex);

    let mut xdp_handle: Option<Box<dyn landscape_common::ebpf::DataplaneGuard>> = None;
    let mut tc_handle: Option<Box<dyn landscape_common::ebpf::DataplaneGuard>> = None;

    match dataplane.install_xdp_intro(ifindex, has_eth_header) {
        Ok(handle) => {
            // `XdpLanRouteHandle` attaches the TC ingress handoff consumer
            // before activating XDP and detaches XDP before TC on drop, so it
            // is the sole owner of the TC ingress hook on this interface.
            dataplane.set_redirect_able(ifindex, true);
            tracing::info!("xdp handoff enabled for {iface_name}");
            xdp_handle = Some(handle);
        }
        Err(err) => {
            tracing::warn!(
                "failed to start xdp lan route for {iface_name}: {err}, starting TC only"
            );
            dataplane.set_redirect_able(ifindex, false);
            match dataplane.install_tc_route(ifindex, has_eth_header, false) {
                Ok(handle) => tc_handle = Some(handle),
                Err(tc_err) => {
                    tracing::error!("failed to start tc lan route for {iface_name}: {tc_err}");
                    service_status.just_change_status(ServiceStatus::Failed);
                    dataplane.del_redirect_able(ifindex);
                    return;
                }
            }
        }
    }

    service_status.just_change_status(ServiceStatus::Running);
    tracing::info!("Waiting for external stop signal");
    service_status.stop_token().cancelled().await;
    tracing::info!("Receiving external stop signal");
    drop(xdp_handle);
    drop(tc_handle);
    dataplane.del_redirect_able(ifindex);

    service_status.just_change_status(ServiceStatus::Stop);
}

#[derive(Clone)]
pub struct RouteLanServiceManagerService {
    store: RouteLanServiceRepository,
    service: ServiceManager<RouteLanService>,
}

#[async_trait::async_trait]
impl ConfigStoreController for RouteLanServiceManagerService {
    type Id = uuid::Uuid;
    type Config = RouteLanServiceConfig;
    type Store = RouteLanServiceRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(_id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::database::ServiceConfigError::NotFound { service_name: "Route Lan" }
    }
}

impl ConfigStoreServiceController for RouteLanServiceManagerService {
    type H = RouteLanService;

    fn get_service(&self) -> &ServiceManager<Self::H> {
        &self.service
    }
}

impl RouteLanServiceManagerService {
    pub async fn new(
        store_service: LandscapeDBServiceProvider,
        route_service: IpRouteService,
        mut dev_observer: IfaceEventReader,
        dataplane: Arc<dyn LanRouteDataplane>,
    ) -> Result<Self, DbError> {
        let store = store_service.route_lan_service_store();
        let server_starter =
            RouteLanService::new(store_service.lan_network_store(), route_service, dataplane);
        let service = ServiceManager::init(store.list().await?, server_starter.clone()).await;

        let networks = store_service.lan_network_store();
        let service_clone = service.clone();
        spawn_task(task_label::task::ROUTE_LAN_OBSERVER, async move {
            while let Ok(msg) = dev_observer.recv().await {
                let IfaceObserverAction::Up(iface_name) = msg else {
                    continue;
                };
                tracing::info!("restart {iface_name} RouteLan service");
                let Ok(Some(id)) = networks.network_for_iface(&iface_name).await else {
                    continue;
                };
                let Ok(Some(service_config)) = store.find_by_id(id).await else {
                    continue;
                };

                let _ = service_clone.update_service(service_config).await;
            }
        });

        let store = store_service.route_lan_service_store();
        Ok(Self { service, store })
    }
}
