use crate::netlink::convert::{DeviceKind, DeviceType, LandscapeInterface};
use landscape_common::{
    domain::iface::DevState,
    domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode},
    utils::time::get_f64_timestamp,
};

use crate::netlink::wifi::{LandscapeWifiInterface, WLANType};

pub fn from_phy_dev(iface: &LandscapeInterface) -> NetworkIfaceConfig {
    from_phy_dev_with_wifi_info(iface, &None)
}

/// Build a persistable config from a live interface, filling in the
/// relationships that `from_phy_dev` intentionally leaves empty:
/// the bridge controller name and the VLAN parent/ID.
///
/// Any code path that turns a live interface into a stored config must use
/// this. Otherwise a VLAN can be persisted as `NoNeedToCreate` (and therefore
/// never recreated on boot), and adopting a bridged interface drops its
/// controller membership.
pub fn from_live_iface(
    iface: &LandscapeInterface,
    all_devs: &[LandscapeInterface],
) -> NetworkIfaceConfig {
    let mut config = from_phy_dev(iface);
    let by_index = |idx: u32| all_devs.iter().find(|dev| dev.index == idx);

    if let Some(controller_id) = iface.controller_id
        && let Some(master) = by_index(controller_id)
    {
        config.controller_name = Some(master.name.clone());
    }

    if matches!(iface.dev_kind, DeviceKind::Vlan)
        && let (Some(vlan_id), Some(parent_idx)) = (iface.vlan_id, iface.peer_link_id)
        && let Some(parent) = by_index(parent_idx)
    {
        config.create_dev_type =
            CreateDevType::Vlan { parent_iface_name: parent.name.clone(), vlan_id };
    }

    config
}

pub fn from_phy_dev_with_wifi_info(
    iface: &LandscapeInterface,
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
        name: iface.name.clone(),
        create_dev_type: create_from(iface),
        controller_name: None,
        enable_in_boot: matches!(iface.dev_status, DevState::Up),
        zone_type,
        wifi_mode,
        xps_rps: None,
        update_at: get_f64_timestamp(),
    }
}

pub fn create_from(iface: &LandscapeInterface) -> CreateDevType {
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
mod tests {
    use super::*;

    fn iface(
        name: &str,
        index: u32,
        dev_kind: DeviceKind,
        dev_type: DeviceType,
    ) -> LandscapeInterface {
        LandscapeInterface {
            name: name.to_string(),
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

    #[test]
    fn from_live_iface_fills_vlan_parent_and_bridge_controller() {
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
        assert_eq!(config.controller_name.as_deref(), Some("br0"));
    }

    #[test]
    fn from_live_iface_keeps_physical_without_vlan_create_type() {
        let physical = iface("eth0", 2, DeviceKind::UnKnow, DeviceType::Ethernet);
        let bridge = iface("br0", 3, DeviceKind::Bridge, DeviceType::Ethernet);
        let mut bridged = iface("eth1", 4, DeviceKind::UnKnow, DeviceType::Ethernet);
        bridged.controller_id = Some(3);

        let config = from_live_iface(&bridged, &[physical, bridge]);
        assert_eq!(config.create_dev_type, CreateDevType::NoNeedToCreate);
        assert_eq!(config.controller_name.as_deref(), Some("br0"));
    }
}
