use landscape_common::database::controller::ConfigStoreController;
use std::sync::Arc;

use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::wan::route::RouteWanServiceConfig;
use landscape_common::domain::wan::route::dataplane::WanRouteDataplane;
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
use landscape_database::route_wan::repository::RouteWanServiceRepository;
use tokio::sync::broadcast::error::RecvError;

use crate::get_iface_by_name;

#[derive(Clone)]
#[allow(dead_code)]
pub struct RouteWanService {
    dataplane: Arc<dyn WanRouteDataplane>,
}

impl RouteWanService {
    pub fn new(dataplane: Arc<dyn WanRouteDataplane>) -> Self {
        RouteWanService { dataplane }
    }
}

#[async_trait::async_trait]
impl ServiceStarterTrait for RouteWanService {
    type Config = RouteWanServiceConfig;

    async fn start(&self, config: RouteWanServiceConfig) -> ServiceHandle {
        let service_status = ServiceHandle::new();

        if config.enable {
            if let Some(iface) = get_iface_by_name(&config.iface_name).await {
                // 契约:返回前进入 Staring,任务内直接 Staring → Running/Failed
                service_status.just_change_status(ServiceStatus::Staring);
                let iface_name = config.iface_name.clone();
                let dataplane = self.dataplane.clone();
                let spawn_status = service_status.clone();
                let task_status = service_status.clone();
                spawn_status.spawn_task_with_resource(
                    task_label::task::ROUTE_WAN_RUN,
                    iface_name.clone(),
                    async move {
                        create_route_wan_service(
                            iface_name,
                            iface.index,
                            iface.has_eth_header(),
                            task_status,
                            dataplane,
                        )
                        .await
                    },
                );
            } else {
                tracing::error!("Interface {} not found", config.iface_name);
                service_status.just_change_status(ServiceStatus::Staring);
                service_status.just_change_status(ServiceStatus::Failed);
            }
        } else {
            service_status.just_change_status(ServiceStatus::Disabled);
        }

        service_status
    }
}

pub async fn create_route_wan_service(
    iface_name: String,
    ifindex: u32,
    has_eth_header: bool,
    service_status: ServiceHandle,
    dataplane: Arc<dyn WanRouteDataplane>,
) {
    tracing::info!("start route wan at ifindex: {ifindex}");
    dataplane.del_redirect_able(ifindex);

    let mut xdp_handle: Option<Box<dyn landscape_common::ebpf::DataplaneGuard>> = None;

    let xdp_ok = match dataplane.install_xdp_route(ifindex, has_eth_header) {
        Ok(handle) => {
            dataplane.set_redirect_able(ifindex, true);
            tracing::info!("xdp handoff enabled for {iface_name}");
            xdp_handle = Some(handle);
            true
        }
        Err(err) => {
            tracing::warn!(
                "failed to start xdp wan route for {iface_name}: {err}, starting TC only"
            );
            dataplane.set_redirect_able(ifindex, false);
            false
        }
    };

    let tc_handle = match dataplane.install_tc_route(ifindex, has_eth_header, xdp_ok) {
        Ok(handle) => handle,
        Err(err) => {
            tracing::error!("failed to start tc wan route for {iface_name}: {err}");
            service_status.just_change_status(ServiceStatus::Failed);
            dataplane.del_redirect_able(ifindex);
            return;
        }
    };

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
pub struct RouteWanServiceManagerService {
    store: RouteWanServiceRepository,
    service: ServiceManager<RouteWanService>,
}

#[async_trait::async_trait]
impl ConfigStoreController for RouteWanServiceManagerService {
    type Id = String;
    type Config = RouteWanServiceConfig;
    type Store = RouteWanServiceRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(_id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::database::ServiceConfigError::NotFound { service_name: "Route Wan" }
    }
}

impl ConfigStoreServiceController for RouteWanServiceManagerService {
    type H = RouteWanService;

    fn get_service(&self) -> &ServiceManager<Self::H> {
        &self.service
    }
}

impl RouteWanServiceManagerService {
    pub async fn new(
        store_service: LandscapeDBServiceProvider,
        mut dev_observer: IfaceEventReader,
        dataplane: Arc<dyn WanRouteDataplane>,
    ) -> Result<Self, DbError> {
        let store = store_service.route_wan_service_store();
        let server_starter = RouteWanService::new(dataplane);
        let service = ServiceManager::init(store.list().await?, server_starter.clone()).await;

        let service_clone = service.clone();
        spawn_task(task_label::task::ROUTE_WAN_OBSERVER, async move {
            loop {
                let iface_name = match dev_observer.recv().await {
                    Ok(IfaceObserverAction::Up(name)) => name,
                    Ok(IfaceObserverAction::Down(_)) => continue,
                    Err(RecvError::Lagged(missed)) => {
                        // Replaying every config would detach healthy XDP/TC routes.
                        tracing::warn!(missed, "WAN route observer missed interface events");
                        continue;
                    }
                    Err(RecvError::Closed) => break,
                };
                match store.find_by_id(iface_name.clone()).await {
                    Ok(Some(config)) => {
                        tracing::info!("restart {iface_name} Route Wan service");
                        let _ = service_clone.update_service(config).await;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::error!(iface_name, %error, "failed to load WAN route config");
                    }
                }
            }
        });

        let store = store_service.route_wan_service_store();
        Ok(Self { service, store })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::domain::wan::route::dataplane::NoopWanRouteDataplane;
    use landscape_common::event::hub::EventHub;
    use landscape_database::repository::Repository;
    use sea_orm::ConnectionTrait;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn route_observer_survives_lag_and_a_failed_config_read() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let hub = EventHub::new();
        let tx = hub.iface_sender();
        let events = hub.spawn();
        let reader = events.subscribe_iface();
        let mut dispatched = events.subscribe_iface();
        // The second subscriber confirms delivery before the observer is started.
        for _ in 0..129 {
            tx.send(IfaceObserverAction::Down("unused".into())).await.unwrap();
            dispatched.recv().await.unwrap();
        }
        let manager =
            RouteWanServiceManagerService::new(db, reader, Arc::new(NoopWanRouteDataplane))
                .await
                .unwrap();
        // A malformed row fails decoding. A disabled service avoids touching host interfaces.
        manager
            .store
            .db()
            .execute_unprepared(
                "INSERT INTO route_wan_service_configs (iface_name,enable,update_at)
             VALUES ('broken',0,'invalid'),('valid',0,1)",
            )
            .await
            .unwrap();
        assert!(manager.store.find_by_id("broken".into()).await.is_err());
        tx.send(IfaceObserverAction::Up("broken".into())).await.unwrap();
        tx.send(IfaceObserverAction::Up("valid".into())).await.unwrap();
        timeout(Duration::from_secs(5), async {
            while manager.service.get_all_status().await.get("valid")
                != Some(&ServiceStatus::Disabled)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        manager.service.stop_service("valid".into()).await;
    }
}
