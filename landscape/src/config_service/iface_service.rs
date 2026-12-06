use std::collections::HashMap;

use landscape_common::database::controller::ConfigStoreController;
pub use landscape_common::domain::iface::api::{
    IfaceInfo, IfaceTopology, IfacesInfo, RawIfaceInfo,
};
use landscape_common::{
    database::store::ConfigStore,
    domain::iface::api::{AddController, BridgeCreate, ChangeZone, VlanCreate},
    domain::iface::{
        CreateDevType, DeviceKind, IfaceConfigError, IfaceCpuSoftBalance, IfaceError,
        IfaceServiceError, IfaceZoneType, NetworkIfaceConfig, WifiMode, validate_bridge_name,
        validate_cpu_soft_balance, validate_vlan_config,
    },
};
use landscape_database::iface::repository::NetIfaceRepository;
use landscape_database::provider::LandscapeDBServiceProvider;

use super::iface_config::{from_live_iface, from_phy_dev};
use crate::get_iface_by_name;
use crate::wan_service::setting_iface_balance;

/// interface manager
#[derive(Clone)]
pub struct IfaceManagerService {
    /// 配置存储
    pub store_service: LandscapeDBServiceProvider,

    pub store: NetIfaceRepository,
}

impl IfaceManagerService {
    pub async fn new(store_service: LandscapeDBServiceProvider) -> Self {
        let store = store_service.iface_store();
        crate::init_devs(store.list().await.unwrap()).await;
        Self { store, store_service }
    }

    async fn resolve_existing_or_live_config(
        &self,
        iface_name: &str,
    ) -> Result<NetworkIfaceConfig, IfaceError> {
        if let Some(config) = self.store.find_by_id(iface_name.to_string()).await? {
            return Ok(config);
        }
        if let Some(iface) = get_iface_by_name(iface_name).await {
            let all_devs = crate::get_all_devices().await;
            return Ok(from_live_iface(&iface, &all_devs));
        }
        Err(IfaceConfigError::NotFound(iface_name.to_string()).into())
    }

    pub async fn ensure_exists(&self, iface_name: &str) -> Result<(), IfaceError> {
        let _ = self.resolve_existing_or_live_config(iface_name).await?;
        Ok(())
    }

    pub async fn ensure_deletable_bridge(&self, name: &str) -> Result<(), IfaceError> {
        let stored = self.store.find_by_id(name.to_string()).await?;
        if let Some(ref cfg) = stored
            && !matches!(cfg.create_dev_type, CreateDevType::Bridge)
        {
            return Err(IfaceConfigError::NotABridge { name: name.to_string() }.into());
        }
        if stored.is_none() && get_iface_by_name(name).await.is_none() {
            return Err(IfaceConfigError::NotFound(name.to_string()).into());
        }
        Ok(())
    }

    pub async fn ensure_deletable_vlan(&self, name: &str) -> Result<(), IfaceError> {
        let stored = self.store.find_by_id(name.to_string()).await?;
        if let Some(ref cfg) = stored {
            if !matches!(cfg.create_dev_type, CreateDevType::Vlan { .. }) {
                return Err(IfaceConfigError::NotAVlan { name: name.to_string() }.into());
            }
            return Ok(());
        }
        if get_iface_by_name(name).await.is_some() {
            return Err(IfaceConfigError::NotAVlan { name: name.to_string() }.into());
        }
        Err(IfaceConfigError::NotFound(name.to_string()).into())
    }

    pub async fn manage_dev(&self, dev_name: String) -> Result<(), IfaceError> {
        if self.store.find_by_id(dev_name.clone()).await?.is_some() {
            return Ok(());
        }
        let iface = get_iface_by_name(&dev_name)
            .await
            .ok_or_else(|| IfaceConfigError::NotFound(dev_name.clone()))?;
        if !iface.can_be_managed() {
            return Err(IfaceConfigError::NotManageable { name: dev_name }.into());
        }
        let all_devs = crate::get_all_devices().await;
        let config = from_live_iface(&iface, &all_devs);
        self.store.upsert(config).await?;
        Ok(())
    }

    pub async fn old_read_ifaces(&self) -> Result<Vec<IfaceTopology>, IfaceError> {
        let all_alive_devs = crate::get_all_devices().await;
        let add_wifi_dev = crate::get_all_wifi_devices().await;
        let all_config = self.list().await?;

        let mut comfig_map: HashMap<String, NetworkIfaceConfig> = HashMap::new();
        for config in all_config.into_iter() {
            comfig_map.insert(config.get_iface_name(), config);
        }

        let mut info = vec![];
        for each in all_alive_devs.into_iter() {
            if each.is_lo() {
                continue;
            }
            let (config, managed) = if let Some(config) = comfig_map.remove(&each.name) {
                (config, true)
            } else {
                (from_phy_dev(&each), false)
            };

            let wifi_info = add_wifi_dev.get(&config.name).cloned();
            info.push(IfaceTopology { config, status: each, wifi_info, managed });
        }

        Ok(info)
    }

    /// 读取所有的配置
    /// 返回已配置的网卡列表和未配置的网卡列表
    pub async fn read_ifaces(&self) -> Result<IfacesInfo, IfaceError> {
        let all_config = self.list().await?;
        let all_alive_devs = crate::get_all_devices().await;
        let mut all_wifi_dev = crate::get_all_wifi_devices().await;

        // 已有配置的 map
        let mut comfig_map: HashMap<String, NetworkIfaceConfig> = HashMap::new();
        for config in all_config.into_iter() {
            comfig_map.insert(config.get_iface_name(), config);
        }

        let mut managed = vec![];
        let mut unmanaged = vec![];

        for each in all_alive_devs.into_iter() {
            let wifi_info = all_wifi_dev.remove(&each.name);

            if let Some(config) = comfig_map.remove(&each.name) {
                // 如果是已经纳入配置的
                managed.push(IfaceInfo { config, status: Some(each), wifi_info });
            } else {
                unmanaged.push(RawIfaceInfo { status: each, wifi_info });
            };
        }
        Ok(IfacesInfo { managed, unmanaged })
    }

    pub async fn create_bridge(&self, bridge_config: BridgeCreate) -> Result<(), IfaceError> {
        validate_bridge_name(&bridge_config.name)?;
        if self.store.find_by_id(bridge_config.name.clone()).await?.is_some()
            || get_iface_by_name(&bridge_config.name).await.is_some()
        {
            return Err(IfaceConfigError::BridgeAlreadyExists { name: bridge_config.name }.into());
        }

        if !crate::create_bridge(bridge_config.name.clone()).await {
            return Err(IfaceServiceError::CreateBridgeFailed { name: bridge_config.name }.into());
        }

        let bridge_info = NetworkIfaceConfig::crate_bridge(bridge_config.name, None);
        self.store.upsert(bridge_info).await?;
        Ok(())
    }

    pub async fn delete_bridge(&self, name: String) -> Result<(), IfaceError> {
        self.ensure_deletable_bridge(&name).await?;
        if get_iface_by_name(&name).await.is_some() && !crate::delete_bridge(name.clone()).await {
            return Err(IfaceServiceError::DeleteBridgeFailed { name }.into());
        }
        let _ = self.delete(name).await?;
        Ok(())
    }

    pub async fn create_vlan(&self, vlan_config: VlanCreate) -> Result<(), IfaceError> {
        let name = match vlan_config.name {
            Some(ref n) if !n.trim().is_empty() => n.clone(),
            _ => format!("{}.{}", vlan_config.parent_iface_name, vlan_config.vlan_id),
        };
        validate_vlan_config(&name, &vlan_config.parent_iface_name, vlan_config.vlan_id)?;

        let parent = get_iface_by_name(&vlan_config.parent_iface_name)
            .await
            .ok_or_else(|| IfaceConfigError::NotFound(vlan_config.parent_iface_name.clone()))?;
        if !parent.has_eth_header()
            || matches!(parent.dev_kind, DeviceKind::Bridge | DeviceKind::Vlan)
        {
            return Err(IfaceConfigError::InvalidVlanParent {
                name: vlan_config.parent_iface_name,
            }
            .into());
        }

        if self.store.find_by_id(name.clone()).await?.is_some()
            || get_iface_by_name(&name).await.is_some()
        {
            return Err(IfaceConfigError::VlanAlreadyExists { name }.into());
        }

        if !crate::create_vlan(name.clone(), parent.index, vlan_config.vlan_id).await {
            return Err(IfaceServiceError::CreateVlanFailed { name }.into());
        }

        let vlan_info = NetworkIfaceConfig::create_vlan(
            name,
            vlan_config.parent_iface_name,
            vlan_config.vlan_id,
            None,
        );
        self.store.upsert(vlan_info).await?;
        Ok(())
    }

    pub async fn delete_vlan(&self, name: String) -> Result<(), IfaceError> {
        self.ensure_deletable_vlan(&name).await?;
        if get_iface_by_name(&name).await.is_some() && !crate::delete_vlan(name.clone()).await {
            return Err(IfaceServiceError::DeleteVlanFailed { name }.into());
        }
        let _ = self.delete(name).await?;
        Ok(())
    }

    pub async fn set_controller(
        &self,
        AddController {
            link_name,
            link_ifindex: _,
            master_name,
            master_ifindex,
        }: AddController,
    ) -> Result<(), IfaceError> {
        if get_iface_by_name(&link_name).await.is_none() {
            return Err(IfaceConfigError::NotFound(link_name).into());
        }

        let iface_info =
            crate::set_controller(&link_name, master_ifindex).await.ok_or_else(|| {
                IfaceServiceError::SetControllerFailed { iface_name: link_name.clone() }
            })?;

        let mut link_config = if let Some(link_config) = self.store.find_by_id(link_name).await? {
            link_config
        } else {
            let all_devs = crate::get_all_devices().await;
            from_live_iface(&iface_info, &all_devs)
        };
        link_config.controller_name = master_name;
        self.store.upsert(link_config).await?;
        Ok(())
    }

    pub async fn change_zone(
        &self,
        ChangeZone { iface_name, zone }: ChangeZone,
    ) -> Result<(), IfaceError> {
        let mut link_config = self.resolve_existing_or_live_config(&iface_name).await?;

        if matches!(zone, IfaceZoneType::Wan) {
            if get_iface_by_name(&iface_name).await.is_some()
                && crate::set_controller(&iface_name, None).await.is_none()
            {
                return Err(IfaceServiceError::SetControllerFailed { iface_name }.into());
            }
            link_config.controller_name = None;
        }
        link_config.zone_type = zone;
        self.store.upsert(link_config).await?;
        Ok(())
    }

    pub async fn change_wifi_mode(
        &self,
        iface_name: String,
        mode: WifiMode,
    ) -> Result<(), IfaceError> {
        let mut link_config = self.resolve_existing_or_live_config(&iface_name).await?;

        // 如果设置为 client 需要清理 controller 配置
        if matches!(mode, WifiMode::Client) {
            if get_iface_by_name(&iface_name).await.is_some()
                && crate::set_controller(&iface_name, None).await.is_none()
            {
                return Err(IfaceServiceError::SetControllerFailed { iface_name }.into());
            }
            link_config.controller_name = None;
        }
        crate::using_iw_change_wifi_mode(&link_config.name, &mode).map_err(|()| {
            IfaceServiceError::ChangeWifiModeFailed { iface_name: link_config.name.clone() }
        })?;
        link_config.wifi_mode = mode;
        self.store.upsert(link_config).await?;
        Ok(())
    }

    pub async fn change_dev_status(
        &self,
        iface_name: String,
        enable_in_boot: bool,
    ) -> Result<(), IfaceError> {
        if get_iface_by_name(&iface_name).await.is_none() {
            return Err(IfaceConfigError::NotFound(iface_name).into());
        }
        if crate::change_dev_status(&iface_name, enable_in_boot).await.is_none() {
            return Err(IfaceServiceError::ChangeDevStatusFailed { iface_name }.into());
        }
        Ok(())
    }

    pub async fn change_dev_boot_status(
        &self,
        iface_name: String,
        enable_in_boot: bool,
    ) -> Result<(), IfaceError> {
        let mut link_config = self.resolve_existing_or_live_config(&iface_name).await?;
        if enable_in_boot
            && get_iface_by_name(&iface_name).await.is_some()
            && crate::change_dev_status(&iface_name, true).await.is_none()
        {
            return Err(IfaceServiceError::ChangeDevStatusFailed { iface_name }.into());
        }

        link_config.enable_in_boot = enable_in_boot;
        self.store.upsert(link_config).await?;
        Ok(())
    }

    pub async fn change_cpu_balance(
        &self,
        iface_name: String,
        balance: Option<IfaceCpuSoftBalance>,
    ) -> Result<(), IfaceError> {
        if let Some(ref cfg) = balance {
            validate_cpu_soft_balance(cfg)?;
        }

        let mut link_config = self.resolve_existing_or_live_config(&iface_name).await?;
        match (&link_config.xps_rps, balance) {
            (None, Some(config)) | (Some(_), Some(config)) => {
                setting_iface_balance(&link_config.name, config.clone())?;
                link_config.xps_rps = Some(config);
            }
            (Some(_), None) => {
                setting_iface_balance(
                    &link_config.name,
                    IfaceCpuSoftBalance { xps: "0".into(), rps: "0".into() },
                )?;
                link_config.xps_rps = None;
            }
            (None, None) => {}
        }
        self.store.upsert(link_config).await?;
        Ok(())
    }

    pub async fn get_iface_config(
        &self,
        key: String,
    ) -> Result<Option<NetworkIfaceConfig>, IfaceError> {
        Ok(self.store.find_by_id(key).await?)
    }

    pub async fn get_all_wan_iface_config(&self) -> Result<Vec<NetworkIfaceConfig>, IfaceError> {
        Ok(self.store.get_all_wan_iface().await?)
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for IfaceManagerService {
    type Id = String;

    type Config = NetworkIfaceConfig;

    type Store = NetIfaceRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service_without_boot_init(provider: LandscapeDBServiceProvider) -> IfaceManagerService {
        let store = provider.iface_store();
        IfaceManagerService { store, store_service: provider }
    }

    #[tokio::test]
    async fn missing_iface_operations_return_not_found_instead_of_silent_ok() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider);

        assert!(matches!(
            svc.manage_dev("nonexistent_iface_xyz".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));
        assert!(matches!(
            svc.change_zone(ChangeZone {
                iface_name: "nonexistent_iface_xyz".to_string(),
                zone: IfaceZoneType::Lan,
            })
            .await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));
        assert!(matches!(
            svc.change_dev_boot_status("nonexistent_iface_xyz".to_string(), false).await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));
    }

    #[tokio::test]
    async fn bridge_guards_reject_non_bridge_delete_and_duplicate_create() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider);

        svc.store
            .upsert(NetworkIfaceConfig {
                name: "eth_mock0".to_string(),
                create_dev_type: CreateDevType::NoNeedToCreate,
                controller_name: None,
                zone_type: IfaceZoneType::Wan,
                enable_in_boot: true,
                wifi_mode: WifiMode::Undefined,
                xps_rps: None,
                update_at: 0.0,
            })
            .await
            .unwrap();

        assert!(matches!(
            svc.ensure_deletable_bridge("eth_mock0").await,
            Err(IfaceError::Config(IfaceConfigError::NotABridge { .. }))
        ));
        assert!(matches!(
            svc.create_bridge(BridgeCreate { name: "eth_mock0".to_string() }).await,
            Err(IfaceError::Config(IfaceConfigError::BridgeAlreadyExists { .. }))
        ));
        assert!(matches!(
            svc.change_cpu_balance(
                "eth_mock0".to_string(),
                Some(IfaceCpuSoftBalance { xps: "not-hex".into(), rps: "1".into() }),
            )
            .await,
            Err(IfaceError::Config(IfaceConfigError::InvalidCpuBalanceMask { field: "xps", .. }))
        ));
    }

    #[tokio::test]
    async fn vlan_guards_reject_non_vlan_delete_invalid_id_and_missing_parent() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider);

        svc.store
            .upsert(NetworkIfaceConfig {
                name: "eth_mock0".to_string(),
                create_dev_type: CreateDevType::NoNeedToCreate,
                controller_name: None,
                zone_type: IfaceZoneType::Wan,
                enable_in_boot: true,
                wifi_mode: WifiMode::Undefined,
                xps_rps: None,
                update_at: 0.0,
            })
            .await
            .unwrap();

        assert!(matches!(
            svc.ensure_deletable_vlan("eth_mock0").await,
            Err(IfaceError::Config(IfaceConfigError::NotAVlan { .. }))
        ));
        assert!(matches!(
            svc.create_vlan(VlanCreate {
                name: None,
                parent_iface_name: "eth0".to_string(),
                vlan_id: 0,
            })
            .await,
            Err(IfaceError::Config(IfaceConfigError::InvalidVlanId { vlan_id: 0 }))
        ));
        assert!(matches!(
            svc.create_vlan(VlanCreate {
                name: None,
                parent_iface_name: "nonexistent_parent_xyz".to_string(),
                vlan_id: 100,
            })
            .await,
            Err(IfaceError::Config(IfaceConfigError::InvalidVlanName { .. }))
        ));
        assert!(matches!(
            svc.create_vlan(VlanCreate {
                name: Some("vlan100".to_string()),
                parent_iface_name: "nonexistent_parent_xyz".to_string(),
                vlan_id: 100,
            })
            .await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));
    }
}
