use landscape_common::database::controller::ConfigStoreController;
use landscape_common::service::controller::ConfigStoreServiceController;
use landscape_database::lan_network::DeletedLanNetwork;
use landscape_database::ops::iface::IfaceCascadeDeleted;

use super::LandscapeApp;

impl LandscapeApp {
    pub(crate) async fn apply_lan_network_deleted(&self, deleted: DeletedLanNetwork) {
        let managed = &self.managed;
        let key = deleted.id.to_string();
        managed.route_lan_service.get_service().stop_service(key.clone()).await;
        managed.lan_ipv6_service.get_service().stop_service(key).await;
        managed
            .dhcp_v4_server_service
            .stop_deleted_network(deleted.id, &deleted.iface_name, deleted.dhcp.as_ref())
            .await;
        managed.enrolled_device_service.notify_changed(deleted.devices).await;
    }

    /// Stops all runtime services attached to `iface_name` without touching
    /// the database or dispatching `notify_deleted`, so a kernel bridge/VLAN
    /// can be removed cleanly before the atomic cascade DB deletion runs.
    pub(crate) async fn stop_iface_services(&self, iface_name: &str) {
        match self.managed.wan_link_service.list().await {
            Ok(links) => {
                for link in links {
                    if link.attach_iface_name == iface_name {
                        self.managed
                            .wan_link_service
                            .get_service()
                            .stop_service(link.id.to_string())
                            .await;
                    }
                }
            }
            Err(error) => {
                tracing::error!(%error, "listing WAN links for '{iface_name}' failed before stop");
            }
        }

        let key = iface_name.to_string();
        self.managed.route_wan_service.get_service().stop_service(key.clone()).await;
        self.managed.wifi_service.get_service().stop_service(key).await;
    }

    /// Applies post-commit runtime cleanup for all dependent services removed
    /// atomically alongside an interface zone change or deletion.
    pub(crate) async fn apply_iface_cascade_deleted(&self, deleted: IfaceCascadeDeleted) {
        for link in deleted.wan_links {
            self.managed.wan_link_service.apply_deleted(link).await;
        }
        if let Some(old) = deleted.route_wan {
            self.managed.route_wan_service.apply_deleted(old).await;
        }
        if let Some(old) = deleted.wifi {
            self.managed.wifi_service.apply_deleted(old).await;
        }
    }
}
