use landscape_common::database::store::ConfigStore;
use landscape_common::domain::device::{
    EnrolledDevice, EnrolledDeviceConfigError, EnrolledDeviceError,
};
use landscape_common::event::hub::{EnrolledDeviceEvent, EnrolledDeviceEventSender};
use landscape_database::enrolled_device::repository::EnrolledDeviceRepository;
use landscape_database::provider::LandscapeDBServiceProvider;
use uuid::Uuid;

#[derive(Clone)]
pub struct EnrolledDeviceService {
    store: EnrolledDeviceRepository,
    dhcp_repo: landscape_database::dhcp_v4_server::repository::DHCPv4ServerRepository,
    device_sender: EnrolledDeviceEventSender,
}

impl EnrolledDeviceService {
    pub async fn new(
        store_provider: LandscapeDBServiceProvider,
        device_sender: EnrolledDeviceEventSender,
    ) -> Self {
        let store = store_provider.enrolled_device_store();
        let dhcp_repo = store_provider.dhcp_v4_server_store();
        Self { store, dhcp_repo, device_sender }
    }

    pub async fn list(&self) -> Result<Vec<EnrolledDevice>, EnrolledDeviceError> {
        Ok(self.store.list().await?)
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<EnrolledDevice>, EnrolledDeviceError> {
        Ok(self.store.find_by_id(id).await?)
    }

    pub async fn push(&self, data: EnrolledDevice) -> Result<(), EnrolledDeviceError> {
        let change = self.store.checked_upsert(data).await?;
        let _ = self
            .device_sender
            .send(EnrolledDeviceEvent::Updated { old: change.old, new: change.new })
            .await;
        Ok(())
    }

    pub async fn delete(&self, id: Uuid) -> Result<(), EnrolledDeviceError> {
        let old = self.store.delete_and_get(id).await?;
        if let Some(old) = old {
            let _ = self.device_sender.send(EnrolledDeviceEvent::Deleted { old }).await;
        }
        Ok(())
    }

    pub async fn validate_ip_range(
        &self,
        iface_name: String,
        ipv4_str: String,
    ) -> Result<bool, EnrolledDeviceError> {
        let ipv4 = ipv4_str
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| EnrolledDeviceConfigError::InvalidIpv4 { ipv4: ipv4_str })?;

        let ip_u32 = u32::from(ipv4);
        Ok(self.dhcp_repo.is_ip_in_subnet(iface_name, ip_u32).await?)
    }

    pub async fn find_out_of_range_bindings(
        &self,
        iface_name: String,
        server_ip: std::net::Ipv4Addr,
        mask: u8,
    ) -> Result<Vec<EnrolledDevice>, EnrolledDeviceError> {
        Ok(self.store.find_out_of_range_bindings(iface_name, server_ip, mask).await?)
    }
}
