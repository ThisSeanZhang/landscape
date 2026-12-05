use std::collections::HashMap;
use std::net::IpAddr;

use futures::stream::TryStreamExt;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode};
use landscape_common::domain::iface::{DevState, LandscapeInterface};
use tracing::error;

pub mod boot;

pub mod arp;
pub mod cert;
pub mod config_service;
pub mod ddns;
pub mod dns;
pub mod docker;
pub mod dump;
pub mod flow;
pub mod geo;
pub mod metric;
pub mod netlink;
pub use crate::netlink::observer;
pub mod wan_link_service;
pub mod wan_service;
pub mod wifi;

pub mod lan_service;
pub mod sys_service;

// Backward-compatible re-exports from netlink module
pub use crate::netlink::link::get_iface_by_name;
pub use netlink::address::set_iface_ip as set_iface_ip_no_limit;
pub use netlink::address::{
    LandscapeSingleIpInfo, addresses_by_iface_id, addresses_by_iface_name, get_existing_linklocal,
    get_ppp_address,
};
pub use netlink::convert::{
    convert_link_kind, convert_link_state, convert_link_type, parse_link_message,
};
pub use netlink::link::{
    change_dev_status, create_bridge, create_vlan, delete_bridge, delete_vlan, get_all_devices,
    set_controller,
};
pub use netlink::wifi::{convert_wifi_type, get_all_wifi_devices, parse_wifi_message};

pub fn gen_default_config(
    interface_map: &HashMap<String, LandscapeInterface>,
) -> Vec<NetworkIfaceConfig> {
    tracing::info!("Scanning all interfaces: {:?}", interface_map.keys().collect::<Vec<&String>>());
    let interfaces: Vec<&LandscapeInterface> = interface_map
        .values()
        .filter(|ifce| !ifce.is_lo())
        .filter(|d| !d.is_virtual_dev())
        .collect();

    if interfaces.is_empty() {
        tracing::info!("No physical interfaces found for auto-init.");
        return vec![];
    }

    let br = NetworkIfaceConfig::crate_default_br_lan();
    let mut dev_configs = vec![];
    let mut added_ifaces = vec![];
    for eth in interfaces {
        // 如果已经有对应的 controller 了就不进行处理了
        if eth.controller_id.is_some() {
            tracing::info!(
                "Skip interface {} because it already has a controller (index: {:?})",
                eth.name,
                eth.controller_id
            );
            continue;
        }
        let mut dev = config_service::iface_config::from_phy_dev(eth);
        dev.controller_name = Some(br.name.clone());
        dev.enable_in_boot = true;
        added_ifaces.push(eth.name.clone());
        dev_configs.push(dev);
    }
    tracing::info!("Interfaces added to bridge {}: {:?}", br.name, added_ifaces);
    dev_configs.push(br);
    dev_configs
}

// 初始化配置
pub async fn init_devs(network_config: Vec<NetworkIfaceConfig>) {
    let handle = match netlink::handle::create_handle() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("failed to create netlink handle: {e:?}");
            return;
        }
    };
    let mut links = handle.link().get().execute();

    let mut interface_map: HashMap<String, LandscapeInterface> = HashMap::new();
    while let Some(msg) = links.try_next().await.unwrap() {
        if let Some(data) = netlink::convert::parse_link_message(msg) {
            interface_map.insert(data.name.clone(), data);
        }
    }

    if network_config.is_empty() {
        tracing::warn!("network config is empty")
    } else {
        let (dev_tx, mut dev_rx) =
            tokio::sync::mpsc::unbounded_channel::<(u8, NetworkIfaceConfig)>();

        for config in network_config.iter() {
            // 检查 wifi 类型
            let _ = using_iw_change_wifi_mode(&config.name, &config.wifi_mode);

            // Setting Iface Balance
            if let Some(balance) = &config.xps_rps
                && let Err(e) = wan_service::setting_iface_balance(&config.name, balance.clone())
            {
                tracing::error!("setting iface balance error: {e:?}");
            }

            dev_tx.send((0, config.clone())).unwrap();
        }

        // 成功初始化的网卡列表
        while let Ok((time, ifconfig)) = dev_rx.try_recv() {
            if time >= 4 {
                tracing::warn!(
                    "skip initializing interface '{}' after {} retries (missing dependency or cycle)",
                    ifconfig.name,
                    time
                );
                continue;
            }

            let current_iface = if let Some(mut current_iface) =
                netlink::link::get_iface_by_name_with_handle(&handle, &ifconfig.name).await
            {
                if let Some(vlan_cfg) = ifconfig.vlan_config()
                    && ifconfig.enable_in_boot
                {
                    if let Some(parent_iface) = netlink::link::get_iface_by_name_with_handle(
                        &handle,
                        &vlan_cfg.parent_dev_name,
                    )
                    .await
                        && let Err(e) =
                            netlink::link::set_link_up_with_handle(&handle, parent_iface.index)
                                .await
                    {
                        tracing::error!(
                            "failed to set VLAN parent '{}' up: {e:?}",
                            vlan_cfg.parent_dev_name
                        );
                    }
                    if netlink::link::set_link_up_with_handle(&handle, current_iface.index)
                        .await
                        .is_ok()
                    {
                        current_iface.dev_status = DevState::Up;
                    }
                }
                current_iface
            } else {
                match &ifconfig.create_dev_type {
                    CreateDevType::Bridge => {
                        use rtnetlink::LinkBridge;
                        if let Err(e) = handle
                            .link()
                            .add(LinkBridge::new(&ifconfig.name).build())
                            .execute()
                            .await
                        {
                            tracing::error!("create bridge '{}' error: {e:?}", ifconfig.name);
                        }
                    }
                    CreateDevType::Vlan(vlan_cfg) => {
                        if let Err(e) =
                            landscape_common::database::validator::ValidatableConfig::validate(
                                &ifconfig,
                            )
                        {
                            tracing::error!(
                                "invalid VLAN interface config '{}': {e}",
                                ifconfig.name
                            );
                            continue;
                        }
                        let Some(parent_iface) = netlink::link::get_iface_by_name_with_handle(
                            &handle,
                            &vlan_cfg.parent_dev_name,
                        )
                        .await
                        else {
                            dev_tx.send((time + 1, ifconfig)).unwrap();
                            continue;
                        };
                        if ifconfig.enable_in_boot
                            && let Err(e) =
                                netlink::link::set_link_up_with_handle(&handle, parent_iface.index)
                                    .await
                        {
                            tracing::error!(
                                "failed to set VLAN parent '{}' up: {e:?}",
                                vlan_cfg.parent_dev_name
                            );
                        }
                        if let Err(e) = netlink::link::create_vlan_with_handle(
                            &handle,
                            &ifconfig.name,
                            parent_iface.index,
                            vlan_cfg.vlan_id,
                            vlan_cfg.protocol,
                            ifconfig.enable_in_boot,
                        )
                        .await
                        {
                            tracing::error!("create vlan '{}' error: {e}", ifconfig.name);
                        }
                    }
                    CreateDevType::NoNeedToCreate => {}
                }

                // 创建后重新进行获取, 如果获取不到 进行下一轮
                let Some(mut current_iface) =
                    netlink::link::get_iface_by_name_with_handle(&handle, &ifconfig.name).await
                else {
                    dev_tx.send((time + 1, ifconfig)).unwrap();
                    continue;
                };
                if ifconfig.enable_in_boot
                    && netlink::link::set_link_up_with_handle(&handle, current_iface.index)
                        .await
                        .is_ok()
                {
                    current_iface.dev_status = DevState::Up;
                }
                current_iface
            };

            // 先检查是否有 master 且 master 是否已经初始化
            if let Some(master_ifac_name) = ifconfig.controller_name.as_ref() {
                if let Some(master_iface) =
                    netlink::link::get_iface_by_name_with_handle(&handle, master_ifac_name).await
                {
                    use netlink_packet_route::link::{LinkAttribute, LinkMessage};
                    let mut msg = LinkMessage::default();
                    msg.header.index = current_iface.index;
                    msg.attributes = vec![LinkAttribute::Controller(master_iface.index)];
                    let create_result = handle.link().change(msg).execute().await;
                    if let Err(e) = create_result {
                        tracing::error!("set controller error: {e:?}");
                    }
                } else {
                    // 找不到 也就是目标还未初始化
                    dev_tx.send((time + 1, ifconfig)).unwrap();
                    continue;
                }
            }

            if ifconfig.enable_in_boot {
                if let Err(e) =
                    netlink::link::set_link_up_with_handle(&handle, current_iface.index).await
                {
                    tracing::error!("set interface '{}' up error: {e:?}", ifconfig.name);
                }
                let ifname = ifconfig.name.clone();
                spawn_task(task_label::task::EVENT_NETLINK_DISPATCH, async move {
                    netlink::ethtool::disable_gro(&ifname).await;
                });
            }

            if matches!(ifconfig.zone_type, IfaceZoneType::Wan)
                && get_existing_linklocal(&ifconfig.name).is_none()
                && let Some(iface) = get_iface_by_name(&ifconfig.name).await
                && let Some(ref mac) = iface.mac
            {
                let ll = mac.to_ipv6_link_local();
                if !set_iface_ip_no_limit(&ifconfig.name, IpAddr::V6(ll), 64).await {
                    error!("Failed to set link-local address {ll} on {}", ifconfig.name);
                }
            }

            interface_map.remove(&ifconfig.name);
        }
    }
}

#[allow(clippy::result_unit_err)]
pub fn using_iw_change_wifi_mode(iface_name: &str, mode: &WifiMode) -> Result<(), ()> {
    tracing::debug!("setting {} to mode: {:?}", iface_name, mode);
    let iw_type = match mode {
        WifiMode::Undefined => return Ok(()),
        WifiMode::Client => "managed",
        WifiMode::AP => "__ap",
    };

    match std::process::Command::new("iw")
        .args(["dev", iface_name, "set", "type", iw_type])
        .output()
    {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => {
            tracing::error!(
                "iw dev {} set type {} exited with {}: {}",
                iface_name,
                iw_type,
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            Err(())
        }
        Err(e) => {
            tracing::error!("failed to execute iw for {}: {}", iface_name, e);
            Err(())
        }
    }
}
