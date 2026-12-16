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

    // Transitional SVI ingress. The member-port dataplane will have its own lifecycle.
    dataplane.set_redirect_able(ifindex, false);
    let tc_handle = match dataplane.install_tc_route(ifindex, has_eth_header, false) {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!(%iface_name, %error, "failed to start LAN TC route");
            service_status.just_change_status(ServiceStatus::Failed);
            dataplane.del_redirect_able(ifindex);
            return;
        }
    };

    service_status.just_change_status(ServiceStatus::Running);
    tracing::info!("Waiting for external stop signal");
    service_status.stop_token().cancelled().await;
    tracing::info!("Receiving external stop signal");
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
    use landscape_common::ebpf::DataplaneGuard;

    struct TcOnly;

    impl LanRouteDataplane for TcOnly {
        fn install_xdp_intro(&self, _: u32, _: bool) -> Result<Box<dyn DataplaneGuard>, String> {
            panic!("LAN SVIs must never attempt XDP");
        }
        fn install_tc_route(
            &self,
            index: u32,
            ethernet: bool,
            handoff: bool,
        ) -> Result<Box<dyn DataplaneGuard>, String> {
            assert_eq!(index, 42);
            assert!(ethernet && !handoff);
            Ok(Box::new(()))
        }
        fn set_redirect_able(&self, _: u32, enabled: bool) {
            assert!(!enabled);
        }
        fn del_redirect_able(&self, _: u32) {}
    }

    #[tokio::test]
    async fn svi_route_starts_tc_without_xdp_or_handoff() {
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        let token = status.stop_token();
        token.cancel();
        create_route_lan_service("ld_sw.10".into(), 42, true, status.clone(), Arc::new(TcOnly))
            .await;
        assert_eq!(status.current(), ServiceStatus::Stop);
    }
}
