use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::store::Change;
use landscape_common::domain::device::{
    EnrolledDevice, EnrolledDeviceConfigError, EnrolledDeviceError,
};
use landscape_common::event::hub::{EnrolledDeviceEvent, EnrolledDeviceEventSender};
use landscape_database::dhcp_v4_server::repository::DHCPv4ServerRepository;
use landscape_database::enrolled_device::repository::EnrolledDeviceRepository;
use landscape_database::provider::LandscapeDBServiceProvider;
use uuid::Uuid;

#[derive(Clone)]
pub struct EnrolledDeviceService {
    store: EnrolledDeviceRepository,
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
        Self { store, dhcp_repo, device_sender }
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
