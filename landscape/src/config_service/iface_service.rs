use std::collections::HashMap;

use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::validator::ValidatableConfig;
pub use landscape_common::domain::iface::api::{IfacesInfo, ManagedIface, UnmanagedIface};
use landscape_common::{
    domain::iface::api::{AddController, ChangeZone, ManageIface, VlanCreate},
    domain::iface::{
        CreateDevType, DeviceKind, IfaceConfigError, IfaceCpuSoftBalance, IfaceError,
        IfaceLifecycle, IfaceServiceError, IfaceZoneType, NetworkIfaceConfig, SysIface, WifiMode,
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

fn check_not_reserved(name: &str) -> Result<(), IfaceError> {
    if is_switch_iface(name) || landscape_common::domain::iface::is_container_bridge(name) {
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

    async fn require_managed(&self, name: &str) -> Result<NetworkIfaceConfig, IfaceError> {
        check_not_reserved(name)?;
        if let Some(config) = self.find_by_id(name.to_owned()).await? {
            return Ok(config);
        }
        if get_iface_by_name(name).await.is_some() {
            return Err(IfaceConfigError::Unmanaged { name: name.into() }.into());
        }
        Err(IfaceConfigError::NotFound(name.into()).into())
    }

    async fn config_from_live(
        &self,
        iface: &SysIface,
        devices: &[SysIface],
    ) -> Result<NetworkIfaceConfig, IfaceError> {
        if !iface.can_be_managed() {
            return Err(IfaceConfigError::NotManageable { name: iface.iface_name.clone() }.into());
        }
        if matches!(iface.dev_kind, DeviceKind::Vlan) {
            validate_external_vlan(&self.store, iface, devices).await?;
        }
        Ok(from_live_iface(iface, devices))
    }

    pub async fn ensure_deletable_bridge(&self, name: &str) -> Result<(), IfaceError> {
        self.deletable_bridge_index(name).await.map(|_| ())
    }

    async fn deletable_bridge_index(&self, name: &str) -> Result<Option<u32>, IfaceError> {
        check_not_reserved(name)?;
        self.store_service.wan_link_store().ensure_iface_links_deletable(name).await?;
        self.store_service.lan_network_store().ensure_iface_deletable(name).await?;
        let stored = self.require_managed(name).await?;
        if !matches!(stored.create_dev_type, CreateDevType::Bridge) {
            return Err(IfaceConfigError::NotABridge { name: name.into() }.into());
        }
        if stored.lifecycle != IfaceLifecycle::Landscape {
            return Err(IfaceConfigError::ExternalDevice { name: name.into() }.into());
        }
        if self.list().await?.iter().any(|c| c.controller_name.as_deref() == Some(name)) {
            return Err(IfaceConfigError::InUse { name: name.into() }.into());
        }
        let live = probe_iface_by_name(name)
            .await
            .map_err(|_| IfaceServiceError::DeleteBridgeFailed { name: name.into() })?;
        match live {
            Some(dev) if matches!(dev.dev_kind, DeviceKind::Bridge) => {
                crate::netlink::lan_switch::check_bridge_ports(name, &Default::default()).await?;
                Ok(Some(dev.index))
            }
            Some(_) => Err(IfaceConfigError::NotABridge { name: name.into() }.into()),
            None => Ok(None),
        }
    }

    pub async fn ensure_deletable_vlan(&self, name: &str) -> Result<(), IfaceError> {
        self.deletable_vlan_index(name).await.map(|_| ())
    }

    async fn deletable_vlan_index(&self, name: &str) -> Result<Option<u32>, IfaceError> {
        check_not_reserved(name)?;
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
        if stored.lifecycle != IfaceLifecycle::Landscape {
            return Err(IfaceConfigError::ExternalDevice { name: name.into() }.into());
        }
        let Some(dev) = live else { return Ok(None) };
        if dev.controller_id.is_some() {
            return Err(IfaceConfigError::InUse { name: name.into() }.into());
        }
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
        self.unmanage_dev(&name).await?;
        Ok(IfaceCascadeDeleted::default())
    }

    pub async fn unmanage_dev(&self, name: &str) -> Result<(), IfaceError> {
        check_not_reserved(name)?;
        self.store_service.iface_ops().unmanage(name).await?;
        Ok(())
    }

    pub async fn manage_dev(&self, name: String, request: ManageIface) -> Result<(), IfaceError> {
        check_not_reserved(&name)?;
        if let Some(existing) = self.find_by_id(name.clone()).await? {
            if existing.lifecycle == request.lifecycle && existing.zone_type == request.zone {
                return Ok(());
            }
            return Err(DbError::Conflict.into());
        }
        let iface = get_iface_by_name(&name)
            .await
            .ok_or_else(|| IfaceConfigError::NotFound(name.clone()))?;
        let mut config = self.config_from_live(&iface, &crate::get_all_devices().await).await?;
        if request.zone == IfaceZoneType::Wan {
            self.ensure_no_vlan_children(&name).await?;
            if name == "docker0" || iface.controller_id.is_some() {
                return Err(IfaceConfigError::InUse { name }.into());
            }
        }
        // The repository enforces LAN ownership, including existing direct bindings.
        config.zone_type = request.zone;
        config.lifecycle = request.lifecycle;
        self.insert(config).await?;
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

        let saved = self.insert(vlan_info).await?;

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

        if config.lifecycle != IfaceLifecycle::Landscape {
            return Err(IfaceConfigError::CannotCreateDev { name: config.name }.into());
        }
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

    // A live controller belongs to Landscape only when it matches the saved name.
    async fn checked_controller(
        config: &NetworkIfaceConfig,
        clear_saved: Option<&str>,
    ) -> Result<Option<SysIface>, IfaceError> {
        if clear_saved.is_some() && clear_saved != config.controller_name.as_deref() {
            return Err(DbError::Conflict.into());
        }
        let probe_error =
            |_| IfaceServiceError::SetControllerFailed { iface_name: config.name.clone() };
        let live = probe_iface_by_name(&config.name).await.map_err(probe_error)?;
        if let Some(index) = live.as_ref().and_then(|d| d.controller_id) {
            let master = crate::netlink::link::probe_iface_by_index(index)
                .await
                .map_err(probe_error)?
                .ok_or(DbError::Conflict)?;
            if Some(&master.iface_name) == config.controller_name.as_ref() {
                // A stale clear-only action must not orphan a restored attachment.
                if clear_saved.is_some() {
                    return Err(DbError::Conflict.into());
                }
            } else if clear_saved.is_none() {
                return Err(IfaceConfigError::InUse { name: config.name.clone() }.into());
            }
        }
        Ok(live)
    }

    async fn release_controller(config: &mut NetworkIfaceConfig) -> Result<(), IfaceError> {
        if Self::checked_controller(config, None).await?.is_some_and(|d| d.controller_id.is_some())
            && crate::set_controller(&config.name, None).await.is_none()
        {
            return Err(
                IfaceServiceError::SetControllerFailed { iface_name: config.name.clone() }.into()
            );
        }
        config.controller_name = None;
        Ok(())
    }

    pub async fn set_controller(
        &self,
        AddController {
            link_name,
            link_ifindex,
            master_name,
            master_ifindex,
            clear_saved_controller,
        }: AddController,
    ) -> Result<(), IfaceError> {
        let mut link_config = self.require_managed(&link_name).await?;
        if clear_saved_controller.is_some() && master_name.is_some() {
            return Err(DbError::Conflict.into());
        }
        let live =
            Self::checked_controller(&link_config, clear_saved_controller.as_deref()).await?;
        if live.as_ref().map_or(0, |dev| dev.index) != link_ifindex
            || master_ifindex.is_some() != master_name.is_some()
        {
            return Err(DbError::Conflict.into());
        }
        let lans = self.store_service.lan_network_store();
        lans.ensure_iface_deletable(&link_name).await?;
        if live.is_none() && master_name.is_some() {
            return Err(IfaceConfigError::NotFound(link_name).into());
        }
        // A saved attachment can outlive either end of the live link.
        if clear_saved_controller.is_some()
            || (master_name.is_none() && live.as_ref().and_then(|dev| dev.controller_id).is_none())
        {
            if link_config.controller_name.take().is_some() {
                self.store_service.iface_ops().update_managed(link_config).await?;
            }
            return Ok(());
        }
        if let Some(master) = &master_name {
            check_not_reserved(master)?;
            if master == "docker0" {
                return Err(IfaceConfigError::InUse { name: master.clone() }.into());
            }
            lans.ensure_iface_deletable(master).await?;
            self.ensure_no_vlan_children(&link_name).await?;
            if !get_iface_by_name(master).await.is_some_and(|m| {
                Some(m.index) == master_ifindex && matches!(m.dev_kind, DeviceKind::Bridge)
            }) {
                return Err(DbError::Conflict.into());
            }
        }
        crate::set_controller(&link_name, master_ifindex).await.ok_or_else(|| {
            IfaceServiceError::SetControllerFailed { iface_name: link_name.clone() }
        })?;
        link_config.controller_name = master_name;
        self.store_service.iface_ops().update_managed(link_config).await?;
        Ok(())
    }

    pub async fn change_zone(
        &self,
        ChangeZone { iface_name, zone }: ChangeZone,
    ) -> Result<IfaceCascadeDeleted, IfaceError> {
        let mut link_config = self.require_managed(&iface_name).await?;
        if link_config.zone_type == zone {
            return Ok(IfaceCascadeDeleted::default());
        }
        if zone != IfaceZoneType::Lan {
            self.store_service.lan_network_store().ensure_iface_deletable(&iface_name).await?;
        }
        if matches!(zone, IfaceZoneType::Wan) {
            if iface_name == "docker0" {
                return Err(IfaceConfigError::InUse { name: iface_name }.into());
            }
            self.ensure_no_vlan_children(&iface_name).await?;
            self.store_service.wan_link_store().ensure_iface_links_deletable(&iface_name).await?;
            Self::release_controller(&mut link_config).await?;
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
        let mut link_config = self.require_managed(&iface_name).await?;

        // 如果设置为 client 需要清理 controller 配置
        if matches!(mode, WifiMode::Client) {
            self.store_service.lan_network_store().ensure_iface_deletable(&iface_name).await?;
            Self::release_controller(&mut link_config).await?;
        }
        crate::using_iw_change_wifi_mode(&link_config.name, &mode).map_err(|()| {
            IfaceServiceError::ChangeWifiModeFailed { iface_name: link_config.name.clone() }
        })?;
        link_config.wifi_mode = mode;
        self.store_service.iface_ops().update_managed(link_config).await?;
        Ok(())
    }

    pub async fn change_dev_status(
        &self,
        iface_name: String,
        enable_in_boot: bool,
    ) -> Result<(), IfaceError> {
        self.require_managed(&iface_name).await?;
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
        let mut link_config = self.require_managed(&iface_name).await?;
        if enable_in_boot
            && get_iface_by_name(&iface_name).await.is_some()
            && crate::change_dev_status(&iface_name, true).await.is_none()
        {
            return Err(IfaceServiceError::ChangeDevStatusFailed { iface_name }.into());
        }

        link_config.enable_in_boot = enable_in_boot;
        self.store_service.iface_ops().update_managed(link_config).await?;
        Ok(())
    }

    pub async fn change_cpu_balance(
        &self,
        iface_name: String,
        balance: Option<IfaceCpuSoftBalance>,
    ) -> Result<(), IfaceError> {
        let mut link_config = self.require_managed(&iface_name).await?;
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
        self.store_service.iface_ops().update_managed(link_config).await?;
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
    use landscape_common::database::store::InternalConfigStore;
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
            .upsert_unchecked(WifiServiceConfig {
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
    async fn offline_controller_can_be_cleared_before_release() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(db.clone());
        let mut port = NetworkIfaceConfig::crate_bridge("offline-port".into(), None);
        port.lifecycle = IfaceLifecycle::External;
        port.create_dev_type = CreateDevType::NoNeedToCreate;
        port.controller_name = Some("br-own".into());
        let name = port.name.clone();
        db.iface_store().insert(port).await.unwrap();
        assert!(svc.delete_offline_iface(name.clone()).await.is_err());
        let detach = AddController {
            link_name: name.clone(),
            link_ifindex: 0,
            master_name: None,
            master_ifindex: None,
            clear_saved_controller: None,
        };
        assert!(
            svc.set_controller(AddController { link_ifindex: 3, ..detach.clone() }).await.is_err()
        );
        assert!(
            svc.set_controller(AddController {
                master_name: Some("br-b".into()),
                master_ifindex: Some(4),
                ..detach.clone()
            })
            .await
            .is_err()
        );
        assert_eq!(
            svc.find_by_id(name.clone()).await.unwrap().unwrap().controller_name.as_deref(),
            Some("br-own")
        );
        svc.set_controller(detach).await.unwrap();
        assert!(svc.find_by_id(name.clone()).await.unwrap().unwrap().controller_name.is_none());
        svc.unmanage_dev(&name).await.unwrap();
        assert!(svc.find_by_id(name).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn only_managed_devices_accept_property_edits() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(db.clone());
        let name = "lo".to_owned();
        let request = ChangeZone { iface_name: name.clone(), zone: IfaceZoneType::Lan };
        assert!(matches!(
            svc.change_zone(request).await,
            Err(IfaceError::Config(IfaceConfigError::Unmanaged { .. }))
        ));
        assert!(svc.change_dev_boot_status(name.clone(), false).await.is_err());
        assert!(svc.change_cpu_balance(name.clone(), None).await.is_err());
        assert!(svc.find_by_id(name).await.unwrap().is_none());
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

    async fn managed_bridge_port() -> (IfaceManagerService, AddController, AddController) {
        let svc = service_without_boot_init(LandscapeDBServiceProvider::mem_test_db().await);
        assert!(crate::create_bridge("br-own".into()).await);
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "p0", "type", "dummy"])
                .status()
                .unwrap()
                .success()
        );
        // A dummy stands in for a previously managed physical port in this namespace.
        for name in ["br-own", "p0"] {
            let iface = get_iface_by_name(name).await.unwrap();
            svc.insert(from_live_iface(&iface, &[])).await.unwrap();
        }
        let bridge = get_iface_by_name("br-own").await.unwrap().index;
        let detach = AddController {
            link_name: "p0".into(),
            link_ifindex: get_iface_by_name("p0").await.unwrap().index,
            master_name: None,
            master_ifindex: None,
            clear_saved_controller: None,
        };
        let attach = AddController {
            master_name: Some("br-own".into()),
            master_ifindex: Some(bridge),
            ..detach.clone()
        };
        (svc, attach, detach)
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires CAP_NET_ADMIN, a private network namespace and iproute2"]
    async fn release_requires_explicit_detach_and_rejects_stale_offline_requests() {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let (svc, attach, detach) = managed_bridge_port().await;
        svc.set_controller(attach.clone()).await.unwrap();
        assert!(svc.unmanage_dev("p0").await.is_err());
        assert!(svc.unmanage_dev("br-own").await.is_err());
        assert!(
            svc.set_controller(AddController { link_ifindex: 0, ..detach.clone() }).await.is_err()
        );
        assert_eq!(get_iface_by_name("p0").await.unwrap().controller_id, attach.master_ifindex);
        svc.set_controller(detach.clone()).await.unwrap();
        assert_eq!(get_iface_by_name("p0").await.unwrap().controller_id, None);

        // The kernel attachment disappeared independently of the saved configuration.
        svc.set_controller(attach).await.unwrap();
        crate::set_controller("p0", None).await.unwrap();
        assert!(svc.unmanage_dev("p0").await.is_err());
        svc.set_controller(detach).await.unwrap();
        svc.unmanage_dev("p0").await.unwrap();
        svc.unmanage_dev("br-own").await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires CAP_NET_ADMIN, a private network namespace and iproute2"]
    async fn clearing_a_stale_controller_preserves_the_external_attachment() {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let (svc, attach, detach) = managed_bridge_port().await;
        // Only an explicit clear of the old name can release a moved port.
        svc.set_controller(attach.clone()).await.unwrap();
        let clear = AddController {
            clear_saved_controller: Some("br-own".into()),
            ..detach.clone()
        };
        assert!(svc.set_controller(clear.clone()).await.is_err());
        assert!(crate::create_bridge("br-other".into()).await);
        let other = get_iface_by_name("br-other").await.unwrap().index;
        crate::set_controller("p0", None).await.unwrap();
        crate::set_controller("p0", Some(other)).await.unwrap();
        assert!(svc.set_controller(detach.clone()).await.is_err());
        assert!(
            svc.set_controller(AddController {
                clear_saved_controller: Some("br-other".into()),
                ..clear.clone()
            })
            .await
            .is_err()
        );
        assert!(
            svc.set_controller(AddController {
                clear_saved_controller: Some("br-own".into()),
                ..attach.clone()
            })
            .await
            .is_err()
        );
        assert!(svc.unmanage_dev("p0").await.is_err());
        svc.set_controller(clear).await.unwrap();
        assert_eq!(get_iface_by_name("p0").await.unwrap().controller_id, Some(other));
        assert!(svc.find_by_id("p0".into()).await.unwrap().unwrap().controller_name.is_none());
        svc.unmanage_dev("p0").await.unwrap();
        assert_eq!(get_iface_by_name("p0").await.unwrap().controller_id, Some(other));
        svc.unmanage_dev("br-own").await.unwrap();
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
        db.lan_network_store().insert(lan).await.unwrap();
        let wifi = seed_wifi(&db, &name).await;
        let request = ManageIface {
            zone: IfaceZoneType::Lan,
            lifecycle: IfaceLifecycle::External,
        };
        assert!(
            svc.change_zone(ChangeZone { iface_name: name.clone(), zone: IfaceZoneType::Lan })
                .await
                .is_err()
        );
        assert!(svc.change_dev_status(name.clone(), true).await.is_err());
        assert!(svc.change_dev_boot_status(name.clone(), true).await.is_err());
        assert!(svc.change_cpu_balance(name.clone(), None).await.is_err());
        assert!(svc.ensure_deletable_bridge(&name).await.is_err());
        assert!(
            svc.manage_dev(
                name.clone(),
                ManageIface { zone: IfaceZoneType::Undefined, ..request.clone() }
            )
            .await
            .is_err()
        );
        assert!(svc.find_by_id(name.clone()).await.unwrap().is_none());
        svc.manage_dev(name.clone(), request.clone()).await.unwrap();
        let saved = svc.find_by_id(name.clone()).await.unwrap().unwrap();
        assert_eq!(saved.zone_type, IfaceZoneType::Lan);
        assert_eq!(saved.lifecycle, IfaceLifecycle::External);
        svc.manage_dev(name.clone(), request).await.unwrap();
        let retried = svc.find_by_id(name.clone()).await.unwrap().unwrap();
        assert_eq!(retried.zone_type, saved.zone_type);
        assert_eq!(retried.update_at, saved.update_at);
        assert!(svc.unmanage_dev(&name).await.is_err());
        let retained = db.wifi_service_store().find_by_id(name).await.unwrap().unwrap();
        assert_eq!(retained.update_at, wifi.update_at);
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires CAP_NET_ADMIN and a private network namespace"]
    async fn external_devices_survive_release_and_are_never_recreated() {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let svc = service_without_boot_init(LandscapeDBServiceProvider::mem_test_db().await);
        let external = ManageIface {
            zone: IfaceZoneType::Undefined,
            lifecycle: IfaceLifecycle::External,
        };
        let owned = ManageIface {
            lifecycle: IfaceLifecycle::Landscape,
            ..external.clone()
        };
        for name in ["docker0", "br-ext", "br-own"] {
            assert!(crate::create_bridge(name.into()).await);
            assert!(svc.ensure_deletable_bridge(name).await.is_err());
        }
        assert!(svc.manage_dev("docker0".into(), owned.clone()).await.is_err());
        assert!(
            svc.manage_dev(
                "docker0".into(),
                ManageIface { zone: IfaceZoneType::Wan, ..external.clone() }
            )
            .await
            .is_err()
        );
        assert!(svc.manage_dev("br-ld0".into(), external.clone()).await.is_err());
        for name in ["docker0", "br-ext"] {
            svc.manage_dev(name.into(), external.clone()).await.unwrap();
            assert!(svc.ensure_deletable_bridge(name).await.is_err());
            assert!(svc.manage_dev(name.into(), owned.clone()).await.is_err());
        }
        svc.unmanage_dev("docker0").await.unwrap();
        assert!(get_iface_by_name("docker0").await.is_some());
        svc.manage_dev("br-own".into(), owned).await.unwrap();
        for name in ["br-ext", "br-own"] {
            assert!(crate::delete_bridge(name.into()).await);
        }
        assert!(svc.create_dev("br-ext".into()).await.is_err());
        crate::init_devs(svc.list().await.unwrap()).await;
        assert!(get_iface_by_name("br-ext").await.is_none());
        assert!(get_iface_by_name("br-own").await.is_some());
        let ip = |args: &str| {
            assert!(
                std::process::Command::new("ip")
                    .args(args.split_whitespace())
                    .status()
                    .unwrap()
                    .success()
            )
        };
        ip("link add veth123 type veth peer name peer");
        ip("link set veth123 master br-own");
        assert!(
            svc.delete_bridge("br-own".into()).await.err().unwrap().to_string().contains("veth123")
        );
        assert_eq!(
            get_iface_by_name("veth123").await.unwrap().controller_id,
            Some(get_iface_by_name("br-own").await.unwrap().index)
        );
        ip("link del veth123");
        ip("link add vport type dummy");
        ip("link set vport master br-own");
        let mut port = NetworkIfaceConfig::crate_bridge("vport".into(), None);
        port.create_dev_type = CreateDevType::NoNeedToCreate;
        port.lifecycle = IfaceLifecycle::External;
        svc.insert(port).await.unwrap();
        assert!(
            svc.change_zone(ChangeZone {
                iface_name: "vport".into(),
                zone: IfaceZoneType::Wan
            })
            .await
            .is_err()
        );
        assert!(get_iface_by_name("vport").await.unwrap().controller_id.is_some());
        ip("link del vport");
        svc.delete_bridge("br-own".into()).await.unwrap();
        assert!(get_iface_by_name("br-own").await.is_none());
    }

    #[tokio::test]
    async fn leaving_lan_requires_detaching_membership() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = service_without_boot_init(provider.clone());
        let name = "zone_mock".to_string();
        let mut iface = NetworkIfaceConfig::crate_bridge(name.clone(), Some(IfaceZoneType::Lan));
        iface.create_dev_type = CreateDevType::NoNeedToCreate;
        iface.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
        svc.insert(iface).await.unwrap();
        let lan = serde_json::from_value(serde_json::json!({
            "mode":{"t":"vlan_filtering","vid":42}, "name":"test"
        }))
        .unwrap();
        let id = provider.lan_network_store().insert(lan).await.unwrap().new.id;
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
            svc.manage_dev(
                "nonexistent_iface_xyz".to_string(),
                ManageIface {
                    zone: IfaceZoneType::Lan,
                    lifecycle: IfaceLifecycle::External
                }
            )
            .await,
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

        svc.insert(NetworkIfaceConfig {
            name: "eth_mock0".to_string(),
            lifecycle: landscape_common::domain::iface::IfaceLifecycle::External,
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

        svc.insert(NetworkIfaceConfig {
            name: "eth_mock0".to_string(),
            lifecycle: landscape_common::domain::iface::IfaceLifecycle::External,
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

        svc.insert(NetworkIfaceConfig {
            name: "eth_mock0".to_string(),
            lifecycle: landscape_common::domain::iface::IfaceLifecycle::External,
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

        svc.insert(NetworkIfaceConfig::create_vlan(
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
