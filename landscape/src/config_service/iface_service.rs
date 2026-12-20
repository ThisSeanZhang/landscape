use std::collections::HashMap;

use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::validator::ValidatableConfig;
pub use landscape_common::domain::iface::api::{IfacesInfo, ManagedIface, UnmanagedIface};
use landscape_common::{
    domain::iface::api::{AddController, ChangeZone, VlanCreate},
    domain::iface::{
        CreateDevType, DeviceKind, IfaceConfigError, IfaceCpuSoftBalance, IfaceError,
        IfaceServiceError, IfaceZoneType, NetworkIfaceConfig, SysIface, WifiMode,
    },
};
use landscape_database::iface::repository::NetIfaceRepository;
use landscape_database::ops::iface::IfaceCascadeDeleted;
use landscape_database::provider::LandscapeDBServiceProvider;

use super::iface_config::from_live_iface;
use crate::get_iface_by_name;
use crate::netlink::link::{create_vlan_with_state, delete_link_by_index, probe_iface_by_name};
use crate::wan_service::setting_iface_balance;
use landscape_common::domain::lan::network::{LAN_BRIDGE_NAME, is_switch_iface};

fn check_not_switch(name: &str) -> Result<(), IfaceError> {
    if is_switch_iface(name) {
        return Err(IfaceConfigError::NotManageable { name: name.to_owned() }.into());
    }
    Ok(())
}

pub(crate) async fn validate_live_vlan_parent(parent: &SysIface) -> Result<(), IfaceConfigError> {
    if !parent.has_eth_header() || matches!(parent.dev_kind, DeviceKind::Bridge | DeviceKind::Vlan)
    {
        return Err(IfaceConfigError::InvalidVlanParent { name: parent.iface_name.clone() });
    }
    // Managed LAN members have a runtime master even without a configured controller.
    if let Some(master) = parent.controller_id
        && !get_iface_by_name(LAN_BRIDGE_NAME).await.is_some_and(|bridge| bridge.index == master)
    {
        return Err(IfaceConfigError::VlanParentZone { name: parent.iface_name.clone() });
    }
    Ok(())
}

/// A direct LAN can reference an external VLAN without adopting it.
pub(crate) async fn validate_external_vlan(
    store: &NetIfaceRepository,
    iface: &SysIface,
    devices: &[SysIface],
) -> Result<(), DbError> {
    let parent = devices.iter().find(|dev| Some(dev.index) == iface.peer_link_id);
    let (Some(parent), Some(_)) = (parent, iface.vlan_id) else {
        return Err(DbError::Validation(
            IfaceConfigError::NotManageable { name: iface.iface_name.clone() }.into(),
        ));
    };
    validate_live_vlan_parent(parent).await.map_err(|err| DbError::Validation(err.into()))?;
    store.ensure_vlan_parent(&parent.iface_name).await
}

fn ensure_live_vlan_available(
    devices: &[SysIface],
    name: &str,
    parent_index: u32,
    vlan_id: u16,
) -> Result<(), IfaceError> {
    // An external VLAN can occupy the same parent and VID under a different name.
    if let Some(existing) = devices.iter().find(|dev| {
        dev.iface_name == name
            || (matches!(dev.dev_kind, DeviceKind::Vlan)
                && dev.peer_link_id == Some(parent_index)
                && dev.vlan_id == Some(vlan_id))
    }) {
        return Err(
            IfaceConfigError::VlanAlreadyExists { name: existing.iface_name.clone() }.into()
        );
    }
    Ok(())
}

/// interface manager
#[derive(Clone)]
pub struct IfaceManagerService {
    /// 配置存储
    pub store_service: LandscapeDBServiceProvider,

    pub store: NetIfaceRepository,
}

impl IfaceManagerService {
    pub fn new(store_service: LandscapeDBServiceProvider) -> Self {
        let store = store_service.iface_store();
        Self { store, store_service }
    }

    /// Returns the configuration and whether it is already persisted.
    async fn resolve_existing_or_live_config(
        &self,
        iface_name: &str,
    ) -> Result<(NetworkIfaceConfig, bool), IfaceError> {
        check_not_switch(iface_name)?;
        if let Some(config) = self.find_by_id(iface_name.to_string()).await? {
            return Ok((config, true));
        }
        if let Some(iface) = get_iface_by_name(iface_name).await {
            return Ok((
                self.config_from_live(&iface, &crate::get_all_devices().await).await?,
                false,
            ));
        }
        Err(IfaceConfigError::NotFound(iface_name.to_string()).into())
    }

    async fn config_from_live(
        &self,
        iface: &SysIface,
        devices: &[SysIface],
    ) -> Result<NetworkIfaceConfig, IfaceError> {
        // Property edits can adopt an interface just like an explicit manage request.
        if !iface.can_be_managed() {
            return Err(IfaceConfigError::NotManageable { name: iface.iface_name.clone() }.into());
        }
        if matches!(iface.dev_kind, DeviceKind::Vlan) {
            validate_external_vlan(&self.store, iface, devices).await?;
        }
        let mut config = from_live_iface(iface, devices);
        // Adoption and first-time property edits both persist this live config.
        if config.zone_type == IfaceZoneType::Undefined
            && self.store_service.lan_network_store().has_direct_binding(&config.name).await?
        {
            config.zone_type = IfaceZoneType::Lan;
        }
        Ok(config)
    }

    pub async fn ensure_exists(&self, iface_name: &str) -> Result<(), IfaceError> {
        let _ = self.resolve_existing_or_live_config(iface_name).await?;
        Ok(())
    }

    pub async fn ensure_deletable_bridge(&self, name: &str) -> Result<(), IfaceError> {
        self.deletable_bridge_index(name).await.map(|_| ())
    }

    async fn deletable_bridge_index(&self, name: &str) -> Result<Option<u32>, IfaceError> {
        check_not_switch(name)?;
        self.store_service.wan_link_store().ensure_iface_links_deletable(name).await?;
        self.store_service.lan_network_store().ensure_iface_deletable(name).await?;
        let stored = self.find_by_id(name.to_string()).await?;
        if let Some(ref cfg) = stored
            && !matches!(cfg.create_dev_type, CreateDevType::Bridge)
        {
            return Err(IfaceConfigError::NotABridge { name: name.to_string() }.into());
        }
        let live = probe_iface_by_name(name)
            .await
            .map_err(|_| IfaceServiceError::DeleteBridgeFailed { name: name.into() })?;
        match live {
            Some(dev) if matches!(dev.dev_kind, DeviceKind::Bridge) => Ok(Some(dev.index)),
            Some(_) => Err(IfaceConfigError::NotABridge { name: name.into() }.into()),
            None if stored.is_some() => Ok(None),
            None => Err(IfaceConfigError::NotFound(name.into()).into()),
        }
    }

    pub async fn ensure_deletable_vlan(&self, name: &str) -> Result<(), IfaceError> {
        self.deletable_vlan_index(name).await.map(|_| ())
    }

    async fn deletable_vlan_index(&self, name: &str) -> Result<Option<u32>, IfaceError> {
        check_not_switch(name)?;
        self.store_service.wan_link_store().ensure_iface_links_deletable(name).await?;
        self.store_service.lan_network_store().ensure_iface_deletable(name).await?;
        let stored = self.find_by_id(name.to_string()).await?;
        let live = probe_iface_by_name(name)
            .await
            .map_err(|_| IfaceServiceError::DeleteVlanFailed { name: name.into() })?;
        let Some(stored) = stored else {
            if live.is_some() {
                return Err(IfaceConfigError::NotAVlan { name: name.into() }.into());
            }
            return Err(IfaceConfigError::NotFound(name.into()).into());
        };
        let CreateDevType::Vlan { parent_iface_name, vlan_id } = stored.create_dev_type else {
            return Err(IfaceConfigError::NotAVlan { name: name.into() }.into());
        };
        let Some(dev) = live else { return Ok(None) };
        // A new interface may have taken the name of an offline VLAN.
        if matches!(dev.dev_kind, DeviceKind::Vlan)
            && dev.vlan_id == Some(vlan_id)
            && let Some(parent) = probe_iface_by_name(&parent_iface_name)
                .await
                .map_err(|_| IfaceServiceError::DeleteVlanFailed { name: name.into() })?
            && dev.peer_link_id == Some(parent.index)
        {
            return Ok(Some(dev.index));
        }
        Err(IfaceConfigError::NotAVlan { name: name.into() }.into())
    }

    pub async fn ensure_deletable_offline_iface(&self, name: &str) -> Result<(), IfaceError> {
        if self.find_by_id(name.to_string()).await?.is_none() {
            return Err(IfaceConfigError::NotFound(name.to_string()).into());
        }
        if get_iface_by_name(name).await.is_some() {
            return Err(IfaceConfigError::IfaceStillPresent { name: name.to_string() }.into());
        }
        Ok(())
    }

    pub async fn delete_offline_iface(
        &self,
        name: String,
    ) -> Result<IfaceCascadeDeleted, IfaceError> {
        self.ensure_deletable_offline_iface(&name).await?;
        let (_, deleted) = self.store_service.iface_ops().delete_iface_cascade(name).await?;
        Ok(deleted)
    }

    pub async fn manage_dev(&self, dev_name: String) -> Result<(), IfaceError> {
        let (config, stored) = self.resolve_existing_or_live_config(&dev_name).await?;
        if !stored {
            self.checked_set(config).await?;
        }
        Ok(())
    }

    /// 读取所有的配置
    /// 返回已纳管的网卡列表（包含系统当前不存在的离线配置）和未纳管的存活网卡列表
    pub async fn read_ifaces(&self) -> Result<IfacesInfo, IfaceError> {
        let all_config = self.list().await?;
        let all_alive_devs = crate::get_all_devices().await;
        let mut all_wifi_dev = crate::get_all_wifi_devices().await;

        // 已有配置的 map
        let mut config_map: HashMap<String, NetworkIfaceConfig> = HashMap::new();
        for config in all_config.into_iter() {
            config_map.insert(config.get_iface_name(), config);
        }

        let mut managed = vec![];
        let mut unmanaged = vec![];

        for each in all_alive_devs.into_iter() {
            if each.is_lo() || is_switch_iface(&each.iface_name) {
                continue;
            }
            let wifi_info = all_wifi_dev.remove(&each.iface_name);

            if let Some(config) = config_map.remove(&each.iface_name) {
                managed.push(ManagedIface { config, status: Some(each), wifi_info });
            } else {
                unmanaged.push(UnmanagedIface { status: each, wifi_info });
            }
        }

        for (_, config) in config_map {
            managed.push(ManagedIface { config, status: None, wifi_info: None });
        }

        Ok(IfacesInfo { managed, unmanaged })
    }

    pub async fn delete_bridge(&self, name: String) -> Result<IfaceCascadeDeleted, IfaceError> {
        if let Some(index) = self.deletable_bridge_index(&name).await?
            && !delete_link_by_index(index).await
        {
            return Err(IfaceServiceError::DeleteBridgeFailed { name }.into());
        }
        let (_, deleted) = self.store_service.iface_ops().delete_iface_cascade(name).await?;
        Ok(deleted)
    }

    async fn ensure_no_vlan_children(&self, name: &str) -> Result<(), IfaceError> {
        self.store.ensure_no_vlan_children(name).await?;
        // Include externally created VLANs that have not been adopted yet.
        let devices = crate::get_all_devices().await;
        if let Some(parent) = devices.iter().find(|d| d.iface_name == name)
            && let Some(child) = devices.iter().find(|d| {
                matches!(d.dev_kind, DeviceKind::Vlan) && d.peer_link_id == Some(parent.index)
            })
        {
            return Err(IfaceConfigError::HasVlanChildren {
                name: name.into(),
                child: child.iface_name.clone(),
            }
            .into());
        }
        Ok(())
    }

    pub async fn create_vlan(&self, vlan_config: VlanCreate) -> Result<(), IfaceError> {
        let name = match vlan_config.name {
            Some(ref n) if !n.trim().is_empty() => n.clone(),
            _ => format!("{}.{}", vlan_config.parent_iface_name, vlan_config.vlan_id),
        };
        let vlan_info = NetworkIfaceConfig::create_vlan(
            name,
            vlan_config.parent_iface_name.clone(),
            vlan_config.vlan_id,
            None,
        );
        vlan_info.validate().map_err(DbError::from)?;

        let parent = get_iface_by_name(&vlan_config.parent_iface_name)
            .await
            .ok_or_else(|| IfaceConfigError::NotFound(vlan_config.parent_iface_name.clone()))?;
        validate_live_vlan_parent(&parent).await?;

        if self.find_by_id(vlan_info.name.clone()).await?.is_some() {
            return Err(IfaceConfigError::VlanAlreadyExists { name: vlan_info.name }.into());
        }
        ensure_live_vlan_available(
            &crate::get_all_devices().await,
            &vlan_info.name,
            parent.index,
            vlan_config.vlan_id,
        )?;

        let saved = self.checked_set(vlan_info).await?;

        if !create_vlan_with_state(
            &saved.name,
            parent.index,
            vlan_config.vlan_id,
            saved.enable_in_boot,
        )
        .await
        {
            if get_iface_by_name(&saved.name).await.is_none() {
                self.store_service.iface_ops().rollback_vlan_create(&saved).await?;
            }
            return Err(IfaceServiceError::CreateVlanFailed { name: saved.name }.into());
        }
        Ok(())
    }

    /// Materialize a missing kernel virtual device (bridge or VLAN) from an
    /// already-stored [`NetworkIfaceConfig`].
    pub async fn create_dev(&self, iface_name: String) -> Result<(), IfaceError> {
        let config = self
            .find_by_id(iface_name.clone())
            .await?
            .ok_or_else(|| IfaceConfigError::NotFound(iface_name.clone()))?;
        config.validate().map_err(DbError::from)?;

        match &config.create_dev_type {
            CreateDevType::NoNeedToCreate => {
                return Err(IfaceConfigError::CannotCreateDev { name: config.name }.into());
            }
            CreateDevType::Bridge => {
                if get_iface_by_name(&config.name).await.is_some() {
                    return Err(IfaceConfigError::BridgeAlreadyExists { name: config.name }.into());
                }
                if !crate::create_bridge(config.name.clone()).await {
                    return Err(IfaceServiceError::CreateBridgeFailed { name: config.name }.into());
                }
            }
            CreateDevType::Vlan { parent_iface_name, vlan_id } => {
                let parent = get_iface_by_name(parent_iface_name)
                    .await
                    .ok_or_else(|| IfaceConfigError::NotFound(parent_iface_name.clone()))?;
                self.store.ensure_vlan_parent(parent_iface_name).await?;
                validate_live_vlan_parent(&parent).await?;
                ensure_live_vlan_available(
                    &crate::get_all_devices().await,
                    &config.name,
                    parent.index,
                    *vlan_id,
                )?;
                if !create_vlan_with_state(
                    &config.name,
                    parent.index,
                    *vlan_id,
                    config.enable_in_boot,
                )
                .await
                {
                    return Err(IfaceServiceError::CreateVlanFailed { name: config.name }.into());
                }
            }
        }

        if let Some(ref controller_name) = config.controller_name
            && let Some(master) = get_iface_by_name(controller_name).await
        {
            let _ = crate::set_controller(&config.name, Some(master.index)).await;
        }
        if config.enable_in_boot && matches!(config.create_dev_type, CreateDevType::Bridge) {
            let _ = crate::change_dev_status(&config.name, true).await;
        }
        if let Some(ref balance) = config.xps_rps {
            let _ = setting_iface_balance(&config.name, balance.clone());
        }

        Ok(())
    }

    pub async fn delete_vlan(&self, name: String) -> Result<IfaceCascadeDeleted, IfaceError> {
        if let Some(index) = self.deletable_vlan_index(&name).await?
            && !delete_link_by_index(index).await
        {
            return Err(IfaceServiceError::DeleteVlanFailed { name }.into());
        }
        let (_, deleted) = self.store_service.iface_ops().delete_iface_cascade(name).await?;
        Ok(deleted)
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

        check_not_switch(&link_name)?;
        self.store_service.lan_network_store().ensure_iface_deletable(&link_name).await?;
        if master_ifindex.is_some() || master_name.is_some() {
            self.ensure_no_vlan_children(&link_name).await?;
        }
        if let Some(master) = &master_name {
            check_not_switch(master)?;
        }
        if let Some(index) = master_ifindex
            && let Some(master) =
                crate::get_all_devices().await.into_iter().find(|iface| iface.index == index)
        {
            check_not_switch(&master.iface_name)?;
        }
        let (mut link_config, _) = self.resolve_existing_or_live_config(&link_name).await?;
        crate::set_controller(&link_name, master_ifindex).await.ok_or_else(|| {
            IfaceServiceError::SetControllerFailed { iface_name: link_name.clone() }
        })?;
        link_config.controller_name = master_name;
        self.checked_set(link_config).await?;
        Ok(())
    }

    pub async fn change_zone(
        &self,
        ChangeZone { iface_name, zone }: ChangeZone,
    ) -> Result<IfaceCascadeDeleted, IfaceError> {
        let (config, stored) = self.resolve_existing_or_live_config(&iface_name).await?;
        self.apply_zone_change(config, stored, zone).await
    }

    async fn apply_zone_change(
        &self,
        mut link_config: NetworkIfaceConfig,
        stored: bool,
        zone: IfaceZoneType,
    ) -> Result<IfaceCascadeDeleted, IfaceError> {
        if link_config.zone_type == zone {
            // Persist an existing direct LAN binding without clearing its services.
            if !stored && zone == IfaceZoneType::Lan {
                self.checked_set(link_config).await?;
            }
            return Ok(IfaceCascadeDeleted::default());
        }
        let iface_name = link_config.name.clone();
        if zone != IfaceZoneType::Lan {
            self.store_service.lan_network_store().ensure_iface_deletable(&iface_name).await?;
        }
        if matches!(zone, IfaceZoneType::Wan) {
            self.ensure_no_vlan_children(&iface_name).await?;
            self.store_service.wan_link_store().ensure_iface_links_deletable(&iface_name).await?;
            if get_iface_by_name(&iface_name).await.is_some()
                && crate::set_controller(&iface_name, None).await.is_none()
            {
                return Err(IfaceServiceError::SetControllerFailed { iface_name }.into());
            }
            link_config.controller_name = None;
        }
        link_config.zone_type = zone;
        let (_, deleted) = self.store_service.iface_ops().change_zone_cascade(link_config).await?;
        Ok(deleted)
    }

    pub async fn change_wifi_mode(
        &self,
        iface_name: String,
        mode: WifiMode,
    ) -> Result<(), IfaceError> {
        let (mut link_config, _) = self.resolve_existing_or_live_config(&iface_name).await?;

        // 如果设置为 client 需要清理 controller 配置
        if matches!(mode, WifiMode::Client) {
            self.store_service.lan_network_store().ensure_iface_deletable(&iface_name).await?;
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
        self.checked_set(link_config).await?;
        Ok(())
    }

    pub async fn change_dev_status(
        &self,
        iface_name: String,
        enable_in_boot: bool,
    ) -> Result<(), IfaceError> {
        check_not_switch(&iface_name)?;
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
        let (mut link_config, _) = self.resolve_existing_or_live_config(&iface_name).await?;
        if enable_in_boot
            && get_iface_by_name(&iface_name).await.is_some()
            && crate::change_dev_status(&iface_name, true).await.is_none()
        {
            return Err(IfaceServiceError::ChangeDevStatusFailed { iface_name }.into());
        }

        link_config.enable_in_boot = enable_in_boot;
        self.checked_set(link_config).await?;
        Ok(())
    }

    pub async fn change_cpu_balance(
        &self,
        iface_name: String,
        balance: Option<IfaceCpuSoftBalance>,
    ) -> Result<(), IfaceError> {
        let (mut link_config, _) = self.resolve_existing_or_live_config(&iface_name).await?;
        let old_balance = link_config.xps_rps.clone();
        link_config.xps_rps = balance.clone();
        link_config.validate().map_err(DbError::from)?;

        match (&old_balance, balance) {
            (None, Some(config)) | (Some(_), Some(config)) => {
                setting_iface_balance(&link_config.name, config)?;
            }
            (Some(_), None) => {
                setting_iface_balance(
                    &link_config.name,
                    IfaceCpuSoftBalance { xps: "0".into(), rps: "0".into() },
                )?;
            }
            (None, None) => {}
        }
        self.checked_set(link_config).await?;
        Ok(())
    }

    pub async fn get_iface_config(
        &self,
        key: String,
    ) -> Result<Option<NetworkIfaceConfig>, IfaceError> {
        Ok(self.find_by_id(key).await?)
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
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::lan::wifi::WifiServiceConfig;

    use super::*;
    use crate::config_service::iface_config::test_iface;
    use landscape_common::domain::iface::DeviceType;

    fn service_without_boot_init(provider: LandscapeDBServiceProvider) -> IfaceManagerService {
        let store = provider.iface_store();
        IfaceManagerService { store, store_service: provider }
    }

    async fn seed_wifi(db: &LandscapeDBServiceProvider, name: &str) -> WifiServiceConfig {
        db.wifi_service_store()
            .upsert(WifiServiceConfig {
                iface_name: name.to_owned(),
                enable: false,
                config: String::new(),
                update_at: 0.0,
            })
            .await
            .unwrap()
            .new
    }

    #[tokio::test]
    async fn first_real_zone_change_clears_stale_services() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(db.clone());
        let iface = test_iface("free0", 7, DeviceKind::UnKnow, DeviceType::Ethernet);
        let name = iface.iface_name.clone();
        let wifi = seed_wifi(&db, &name).await;
        let free = svc.config_from_live(&iface, &[]).await.unwrap();
        let unchanged =
            svc.apply_zone_change(free.clone(), false, IfaceZoneType::Undefined).await.unwrap();
        assert!(unchanged.wifi.is_none());
        assert!(svc.find_by_id(name.clone()).await.unwrap().is_none());

        let deleted = svc.apply_zone_change(free, false, IfaceZoneType::Lan).await.unwrap();
        assert_eq!(deleted.wifi.unwrap().update_at, wifi.update_at);
        assert!(db.wifi_service_store().find_by_id(name.clone()).await.unwrap().is_none());
        assert_eq!(svc.find_by_id(name).await.unwrap().unwrap().zone_type, IfaceZoneType::Lan);
    }

    #[tokio::test]
    async fn dynamic_devices_cannot_be_adopted_by_property_edits() {
        let svc = service_without_boot_init(LandscapeDBServiceProvider::mem_test_db().await);
        for iface in [
            test_iface("ppp0", 7, DeviceKind::UnKnow, DeviceType::Ppp),
            test_iface("dummy0", 8, DeviceKind::Dummy, DeviceType::Ethernet),
            test_iface("veth0", 9, DeviceKind::Veth, DeviceType::Ethernet),
        ] {
            assert!(matches!(
                svc.config_from_live(&iface, &[]).await,
                Err(IfaceError::Config(IfaceConfigError::NotManageable { .. }))
            ));
        }
    }

    #[test]
    fn external_vlan_reserves_name_and_parent_vid_pair() {
        let mut vlan = test_iface("external", 8, DeviceKind::Vlan, DeviceType::Ethernet);
        vlan.peer_link_id = Some(7);
        vlan.vlan_id = Some(81);
        let devices = [vlan];
        for (name, parent, vid) in [("external", 9, 82), ("trunk0.81", 7, 81)] {
            assert!(matches!(
                ensure_live_vlan_available(&devices, name, parent, vid),
                Err(IfaceError::Config(IfaceConfigError::VlanAlreadyExists { .. }))
            ));
        }
        assert!(ensure_live_vlan_available(&devices, "trunk1.81", 9, 81).is_ok());
        assert!(ensure_live_vlan_available(&devices, "trunk0.82", 7, 82).is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires CAP_NET_ADMIN, a private network namespace and iproute2"]
    async fn explicit_lan_adoption_keeps_existing_services_and_version_on_retry() {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let name = "br-ext".to_owned();
        assert!(crate::create_bridge(name.clone()).await);
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(db.clone());
        let lan = serde_json::from_value(serde_json::json!({
            "mode": {"t":"interface","iface_name":name,"create_bridge":false}
        }))
        .unwrap();
        db.lan_network_store().checked_upsert(lan).await.unwrap();
        let wifi = seed_wifi(&db, &name).await;
        let request = ChangeZone { iface_name: name.clone(), zone: IfaceZoneType::Lan };
        assert!(svc.find_by_id(name.clone()).await.unwrap().is_none());
        let deleted = svc.change_zone(request.clone()).await.unwrap();
        assert!(deleted.wifi.is_none());
        let saved = svc.find_by_id(name.clone()).await.unwrap().unwrap();
        assert_eq!(saved.zone_type, IfaceZoneType::Lan);

        svc.change_zone(request).await.unwrap();
        let retried = svc.find_by_id(name.clone()).await.unwrap().unwrap();
        assert_eq!(retried.zone_type, saved.zone_type);
        assert_eq!(retried.update_at, saved.update_at);
        let retained = db.wifi_service_store().find_by_id(name).await.unwrap().unwrap();
        assert_eq!(retained.update_at, wifi.update_at);
    }

    #[tokio::test]
    async fn leaving_lan_requires_detaching_membership() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider.clone());
        let name = "zone_mock".to_string();
        let mut iface = NetworkIfaceConfig::crate_bridge(name.clone(), Some(IfaceZoneType::Lan));
        iface.create_dev_type = CreateDevType::NoNeedToCreate;
        svc.checked_set(iface).await.unwrap();
        let lan = serde_json::from_value(serde_json::json!({
            "mode":{"t":"vlan_filtering","vid":42}, "name":"test"
        }))
        .unwrap();
        let id = provider.lan_network_store().checked_upsert(lan).await.unwrap().new.id;
        let members = provider.lan_network_member_store();
        let binding = members.save_member(id, name.clone(), false, None).await.unwrap();

        assert!(
            svc.change_zone(ChangeZone {
                iface_name: name.clone(),
                zone: IfaceZoneType::Undefined,
            })
            .await
            .is_err()
        );
        assert!(
            svc.change_zone(ChangeZone { iface_name: name.clone(), zone: IfaceZoneType::Wan })
                .await
                .is_err()
        );
        let saved = provider.iface_store().find_by_id(name).await.unwrap().unwrap();
        assert_eq!(saved.zone_type, IfaceZoneType::Lan);
        assert_eq!(members.list().await.unwrap(), vec![binding]);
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
        assert!(matches!(
            svc.create_dev("nonexistent_iface_xyz".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));
    }

    #[tokio::test]
    async fn reject_non_bridge_delete_and_invalid_cpu_masks() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider);

        svc.checked_set(NetworkIfaceConfig {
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
            svc.change_cpu_balance(
                "eth_mock0".to_string(),
                Some(IfaceCpuSoftBalance { xps: "not-hex".into(), rps: "1".into() }),
            )
            .await,
            Err(IfaceError::Database(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::InvalidCpuBalanceMask { field: "xps", .. }
            ))))
        ));
    }

    #[tokio::test]
    async fn vlan_guards_reject_non_vlan_delete_invalid_id_and_missing_parent() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider);

        svc.checked_set(NetworkIfaceConfig {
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
            Err(IfaceError::Database(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::InvalidVlanId { vlan_id: 0 }
            ))))
        ));
        assert!(matches!(
            svc.create_vlan(VlanCreate {
                name: None,
                parent_iface_name: "nonexistent_parent_xyz".to_string(),
                vlan_id: 100,
            })
            .await,
            Err(IfaceError::Database(DbError::Validation(ServiceConfigError::Iface(
                IfaceConfigError::InvalidVlanName { .. }
            ))))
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

    #[tokio::test]
    async fn create_dev_guards_reject_non_creatable_and_missing_vlan_parent() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider);

        svc.checked_set(NetworkIfaceConfig {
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

        svc.checked_set(NetworkIfaceConfig::create_vlan(
            "vlan100".to_string(),
            "nonexistent_parent_xyz".to_string(),
            100,
            None,
        ))
        .await
        .unwrap();

        assert!(matches!(
            svc.create_dev("eth_mock0".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::CannotCreateDev { .. }))
        ));
        assert!(matches!(
            svc.create_dev("vlan100".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));

        // Offline physical NIC and offline VLAN configs can both be deleted.
        svc.delete_offline_iface("eth_mock0".to_string()).await.unwrap();
        assert!(svc.find_by_id("eth_mock0".to_string()).await.unwrap().is_none());
        assert!(matches!(
            svc.delete_offline_iface("eth_mock0".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::NotFound(_)))
        ));
    }
}
