use landscape_common::database::controller::ConfigStoreController;
use landscape_database::lan_network::repository::LanNetworkRepository;
use std::sync::Arc;

use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::lan::route::RouteLanServiceConfig;
use landscape_common::domain::lan::route::dataplane::LanRouteDataplane;
use landscape_common::{
    concurrency::task_label,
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
        let Ok(lan) = self.networks.resolve_interface(config.lan_network_id).await else {
            tracing::warn!(network = %config.lan_network_id, "LAN network unavailable");
            service_status.just_change_status(ServiceStatus::Staring);
            service_status.just_change_status(ServiceStatus::Failed);
            return service_status;
        };
        let iface_name = lan.iface_name;
        let vid = lan.vid;

        if config.enable {
            if let Some(iface) = get_iface_by_name(&iface_name).await {
                let route_name = format!("{}-static", iface_name);
                let route_service = self.route_service.clone();
                let static_routes: Vec<_> = config
                    .static_routes
                    .into_iter()
                    .flat_map(|routes| routes.into_iter())
                    .map(|e2| e2.to_lan_info(iface.index, vid, &iface.iface_name, iface.mac))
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
                        create_route_lan_service(iface.index, task_status, dataplane).await;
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
    ifindex: u32,
    service_status: ServiceHandle,
    dataplane: Arc<dyn LanRouteDataplane>,
) {
    tracing::info!("start route lan at ifindex: {ifindex}");
    dataplane.del_redirect_able(ifindex);

    // The LAN member manager owns TC ingress. Keep SVI egress on the kernel
    // VLAN/bridge path, including when more than one port shares this LAN.
    dataplane.set_redirect_able(ifindex, false);

    service_status.just_change_status(ServiceStatus::Running);
    tracing::info!("Waiting for external stop signal");
    service_status.stop_token().cancelled().await;
    tracing::info!("Receiving external stop signal");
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
        dataplane: Arc<dyn LanRouteDataplane>,
    ) -> Result<Self, DbError> {
        let store = store_service.route_lan_service_store();
        let server_starter =
            RouteLanService::new(store_service.lan_network_store(), route_service, dataplane);
        let service = ServiceManager::init(store.list().await?, server_starter.clone()).await;

        Ok(Self { service, store })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct SviState(Mutex<Vec<(u32, Option<bool>)>>);

    impl LanRouteDataplane for SviState {
        fn set_redirect_able(&self, index: u32, enabled: bool) {
            self.0.lock().unwrap().push((index, Some(enabled)));
        }
        fn del_redirect_able(&self, index: u32) {
            self.0.lock().unwrap().push((index, None));
        }
    }

    #[tokio::test]
    async fn svi_route_keeps_kernel_egress_until_stop() {
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.stop_token().cancel();
        let state = Arc::new(SviState::default());
        create_route_lan_service(42, status.clone(), state.clone()).await;
        assert_eq!(status.current(), ServiceStatus::Stop);
        assert_eq!(*state.0.lock().unwrap(), [(42, None), (42, Some(false)), (42, None)]);
    }
}
