use crate::netlink::convert::{DeviceKind, DeviceType, SysIface};
use landscape_common::{
    domain::iface::DevState,
    domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode},
    utils::time::get_f64_timestamp,
};

use crate::netlink::wifi::{LandscapeWifiInterface, WLANType};

pub fn from_phy_dev(iface: &SysIface) -> NetworkIfaceConfig {
    from_phy_dev_with_wifi_info(iface, &None)
}

/// Preserve device identity on adoption. A live bridge relationship belongs
/// to its original owner until membership is explicitly configured.
pub fn from_live_iface(iface: &SysIface, all_devs: &[SysIface]) -> NetworkIfaceConfig {
    let mut config = from_phy_dev(iface);
    let by_index = |idx: u32| all_devs.iter().find(|dev| dev.index == idx);

    if matches!(iface.dev_kind, DeviceKind::Vlan)
        && let (Some(vlan_id), Some(parent_idx)) = (iface.vlan_id, iface.peer_link_id)
        && let Some(parent) = by_index(parent_idx)
    {
        config.create_dev_type = CreateDevType::Vlan {
            parent_iface_name: parent.iface_name.clone(),
            vlan_id,
        };
    }

    config
}

pub fn from_phy_dev_with_wifi_info(
    iface: &SysIface,
    wifi_info: &Option<LandscapeWifiInterface>,
) -> NetworkIfaceConfig {
    let zone_type = match iface.dev_type {
        DeviceType::Ppp => IfaceZoneType::Wan,
        _ => IfaceZoneType::Undefined,
    };
    let wifi_mode = if let Some(info) = wifi_info {
        match info.wifi_type {
            WLANType::Station => WifiMode::Client,
            WLANType::Ap => WifiMode::AP,
            _ => WifiMode::Undefined,
        }
    } else {
        WifiMode::default()
    };
    NetworkIfaceConfig {
        name: iface.iface_name.clone(),
        lifecycle: landscape_common::domain::iface::IfaceLifecycle::External,
        create_dev_type: create_from(iface),
        controller_name: None,
        enable_in_boot: matches!(iface.dev_status, DevState::Up),
        zone_type,
        wifi_mode,
        xps_rps: None,
        update_at: get_f64_timestamp(),
    }
}

pub fn create_from(iface: &SysIface) -> CreateDevType {
    if !iface.is_virtual_dev() {
        CreateDevType::default()
    } else {
        match iface.dev_kind {
            DeviceKind::Bridge => CreateDevType::Bridge,
            _ => CreateDevType::default(),
        }
    }
}

#[cfg(test)]
pub(super) fn test_iface(
    name: &str,
    index: u32,
    dev_kind: DeviceKind,
    dev_type: DeviceType,
) -> SysIface {
    SysIface {
        iface_name: name.to_string(),
        index,
        mac: None,
        perm_mac: None,
        dev_type,
        dev_kind,
        dev_status: DevState::Up,
        controller_id: None,
        carrier: true,
        netns_id: None,
        peer_link_id: None,
        vlan_id: None,
        is_wireless: false,
    }
}

#[cfg(test)]
mod tests {
    use super::test_iface as iface;
    use super::*;

    #[test]
    fn from_live_iface_preserves_vlan_identity_without_adopting_its_controller() {
        let physical = iface("eth0", 2, DeviceKind::UnKnow, DeviceType::Ethernet);
        let bridge = iface("br0", 3, DeviceKind::Bridge, DeviceType::Ethernet);
        let mut vlan = iface("eth0.100", 10, DeviceKind::Vlan, DeviceType::Ethernet);
        vlan.peer_link_id = Some(2);
        vlan.vlan_id = Some(100);
        vlan.controller_id = Some(3);

        let config = from_live_iface(&vlan, &[physical, bridge]);
        assert_eq!(
            config.create_dev_type,
            CreateDevType::Vlan { parent_iface_name: "eth0".into(), vlan_id: 100 }
        );
        assert!(config.controller_name.is_none());
    }

    #[test]
    fn from_live_iface_keeps_physical_without_vlan_create_type() {
        let physical = iface("eth0", 2, DeviceKind::UnKnow, DeviceType::Ethernet);
        let bridge = iface("br0", 3, DeviceKind::Bridge, DeviceType::Ethernet);
        let mut bridged = iface("eth1", 4, DeviceKind::UnKnow, DeviceType::Ethernet);
        bridged.controller_id = Some(3);

        let config = from_live_iface(&bridged, &[physical, bridge]);
        assert_eq!(config.create_dev_type, CreateDevType::NoNeedToCreate);
        assert!(config.controller_name.is_none());
    }
}
