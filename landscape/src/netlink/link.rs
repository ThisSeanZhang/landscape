use futures::stream::TryStreamExt;
use landscape_common::domain::iface::{DeviceKind, LandscapeInterface, VlanProto};
use rtnetlink::Handle;

use super::convert::{parse_link_message, to_netlink_vlan_proto};
use super::handle::create_handle;

pub async fn get_iface_by_name(name: &str) -> Option<LandscapeInterface> {
    let handle = create_handle().ok()?;
    let mut links = handle.link().get().match_name(name.to_string()).execute();

    if let Ok(Some(msg)) = links.try_next().await { parse_link_message(msg) } else { None }
}

pub async fn get_iface_by_name_with_handle(
    handle: &Handle,
    name: &str,
) -> Option<LandscapeInterface> {
    let mut links = handle.link().get().match_name(name.to_string()).execute();

    if let Ok(Some(msg)) = links.try_next().await { parse_link_message(msg) } else { None }
}

pub async fn get_all_devices() -> Vec<LandscapeInterface> {
    let handle = match create_handle() {
        Ok(h) => h,
        Err(_) => return vec![],
    };
    let mut links = handle.link().get().execute();
    let mut result = vec![];
    while let Some(msg) = links.try_next().await.unwrap() {
        if let Some(data) = parse_link_message(msg) {
            if data.is_lo() {
                continue;
            }
            result.push(data);
        }
    }
    result
}

pub async fn create_bridge(name: String) -> bool {
    use rtnetlink::LinkBridge;

    let handle = match create_handle() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("create netlink handle for bridge '{name}' failed: {e:?}");
            return false;
        }
    };
    match handle.link().add(LinkBridge::new(&name).build()).execute().await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!("create bridge '{name}' failed: {e:?}");
            false
        }
    }
}

pub async fn set_link_up_with_handle(handle: &Handle, index: u32) -> Result<(), rtnetlink::Error> {
    use netlink_packet_route::link::{LinkFlags, LinkMessage};

    let mut msg = LinkMessage::default();
    msg.header.index = index;
    msg.header.flags = LinkFlags::Up;
    msg.header.change_mask = LinkFlags::Up;
    handle.link().change(msg).execute().await
}

pub async fn set_link_up(index: u32) -> bool {
    let Ok(handle) = create_handle() else {
        return false;
    };
    set_link_up_with_handle(&handle, index).await.is_ok()
}

pub async fn create_vlan_with_handle(
    handle: &Handle,
    name: &str,
    parent_index: u32,
    vlan_id: u16,
    proto: VlanProto,
    bring_up: bool,
) -> Result<(), String> {
    use rtnetlink::LinkVlan;

    let mut builder =
        LinkVlan::new(name, parent_index, vlan_id).protocol(to_netlink_vlan_proto(proto));
    if bring_up {
        builder = builder.up();
    }
    handle.link().add(builder.build()).execute().await.map_err(|e| {
        format!("failed to create VLAN '{name}' (id={vlan_id}) on ifindex {parent_index}: {e}")
    })?;

    if bring_up
        && let Some(created) = get_iface_by_name_with_handle(handle, name).await
        && let Err(e) = set_link_up_with_handle(handle, created.index).await
    {
        tracing::warn!("failed to set newly created VLAN '{}' up: {e}", name);
    }

    Ok(())
}

pub async fn create_vlan(
    name: &str,
    parent_index: u32,
    vlan_id: u16,
    proto: VlanProto,
) -> Result<(), String> {
    let handle = create_handle().map_err(|e| format!("failed to create netlink handle: {e}"))?;
    create_vlan_with_handle(&handle, name, parent_index, vlan_id, proto, true).await
}

pub async fn delete_vlan(name: String) -> bool {
    let handle = match create_handle() {
        Ok(h) => h,
        Err(_) => return false,
    };
    let Some(iface) = get_iface_by_name_with_handle(&handle, &name).await else {
        return false;
    };
    if !matches!(iface.dev_kind, DeviceKind::Vlan) {
        tracing::error!(
            "refusing to delete interface '{}': expected vlan, got {:?}",
            name,
            iface.dev_kind
        );
        return false;
    }
    match handle.link().del(iface.index).execute().await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!("delete vlan '{}' error: {e:?}", name);
            false
        }
    }
}

pub async fn delete_bridge(name: String) -> bool {
    let handle = match create_handle() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("create netlink handle for deleting bridge '{name}' failed: {e:?}");
            return false;
        }
    };
    let mut result = handle.link().get().match_name(name.clone()).execute();
    loop {
        match result.try_next().await {
            Ok(link) => match link {
                Some(link) => match handle.link().del(link.header.index).execute().await {
                    Ok(()) => return true,
                    Err(e) => {
                        tracing::error!("delete bridge '{name}' failed: {e:?}");
                    }
                },
                None => {
                    return false;
                }
            },
            Err(e) => {
                tracing::error!("lookup bridge '{name}' for delete failed: {e:?}");
                return false;
            }
        }
    }
}

/// Attach the link to a bridge (its controller).
/// This is equivalent to ip link set LINK master BRIDGE.
/// To succeed, both the bridge and the link that is being attached must be UP.
pub async fn set_controller(
    link_name: &str,
    master_index: Option<u32>,
) -> Option<LandscapeInterface> {
    if let Some(dev) = get_iface_by_name(link_name).await {
        use netlink_packet_route::link::{LinkAttribute, LinkMessage};

        let handle = match create_handle() {
            Ok(h) => h,
            Err(e) => {
                tracing::error!("create netlink handle for '{link_name}' failed: {e:?}");
                return None;
            }
        };
        let mut msg = LinkMessage::default();
        msg.header.index = dev.index;
        msg.attributes = vec![LinkAttribute::Controller(master_index.unwrap_or(0))];

        match handle.link().change(msg).execute().await {
            Ok(()) => Some(dev),
            Err(e) => {
                tracing::error!(
                    "set controller {:?} on '{}' failed: {e:?}",
                    master_index,
                    link_name
                );
                None
            }
        }
    } else {
        None
    }
}

pub async fn change_dev_status(iface_name: &str, up: bool) -> Option<LandscapeInterface> {
    if let Some(dev) = get_iface_by_name(iface_name).await {
        let status = if up { "up" } else { "down" };
        match std::process::Command::new("ip").args(["link", "set", iface_name, status]).output() {
            Ok(output) if output.status.success() => Some(dev),
            Ok(output) => {
                tracing::error!(
                    "ip link set {} {} exited with {}: {}",
                    iface_name,
                    status,
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                None
            }
            Err(e) => {
                tracing::error!("failed to execute ip link set {iface_name} {status}: {e}");
                None
            }
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::{
        database::store::ConfigStore,
        domain::iface::{
            DevState, DeviceKind, IfaceConfigError, IfaceError, IfaceZoneType, NetworkIfaceConfig,
            VlanProto, api::VlanCreate,
        },
    };
    use landscape_database::provider::LandscapeDBServiceProvider;
    use rtnetlink::LinkDummy;

    use super::*;
    use crate::config_service::iface_service::IfaceManagerService;

    /// Real-kernel Netlink test inside an isolated network namespace:
    /// `LANDSCAPE_IN_ISOLATED_NETNS=1 unshare -Urn cargo test --locked -p landscape --lib netns_vlan_lifecycle_and_qinq_init_devs -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "requires isolated network namespace (run via unshare -Urn with LANDSCAPE_IN_ISOLATED_NETNS=1)"]
    async fn netns_vlan_lifecycle_and_qinq_init_devs() {
        assert_eq!(
            std::env::var("LANDSCAPE_IN_ISOLATED_NETNS").as_deref(),
            Ok("1"),
            "refusing to mutate network interfaces outside an isolated netns"
        );
        // Extra safety check: an isolated fresh netns has only loopback initially.
        assert!(
            get_all_devices().await.is_empty(),
            "expected empty non-loopback device list in fresh netns"
        );

        let handle = create_handle().expect("netlink handle");
        handle.link().add(LinkDummy::new("dummy0").build()).execute().await.expect("create dummy0");

        let dummy0 = get_iface_by_name("dummy0").await.expect("dummy0 present");
        assert!(matches!(dummy0.dev_kind, DeviceKind::Dummy));

        // 1. Direct rtnetlink 802.1Q creation + link UP + metadata parsing + safe deletion.
        set_link_up_with_handle(&handle, dummy0.index).await.expect("dummy0 up");
        create_vlan("dummy0.100", dummy0.index, 100, VlanProto::Ieee8021Q)
            .await
            .expect("create dummy0.100");

        let vlan100 = get_iface_by_name("dummy0.100").await.expect("dummy0.100 present");
        assert!(matches!(vlan100.dev_kind, DeviceKind::Vlan));
        assert_eq!(vlan100.peer_link_id, Some(dummy0.index));
        assert_eq!(vlan100.vlan_id, Some(100));
        assert_eq!(vlan100.vlan_protocol, Some(VlanProto::Ieee8021Q));
        assert!(
            matches!(vlan100.dev_status, DevState::Up | DevState::Unknown),
            "unexpected state: {:?}",
            vlan100.dev_status
        );

        // Safety guardrail: delete_vlan must refuse to delete a non-VLAN device!
        assert!(!delete_vlan("dummy0".to_string()).await);
        assert!(get_iface_by_name("dummy0").await.is_some());

        assert!(delete_vlan("dummy0.100".to_string()).await);
        assert!(get_iface_by_name("dummy0.100").await.is_none());

        // 2. Topological reverse-order init_devs:
        //    3-level stacked VLAN chain listed in reverse order (vlan400 -> dummy0.200.300 -> dummy0.200)
        //    while parent dummy0 starts DOWN! Also attach to br_lan when bridge.ko is loaded in kernel.
        {
            use netlink_packet_route::link::{LinkFlags, LinkMessage};
            let mut down = LinkMessage::default();
            down.header.index = dummy0.index;
            down.header.flags = LinkFlags::empty();
            down.header.change_mask = LinkFlags::Up;
            handle.link().change(down).execute().await.expect("set dummy0 down");
        }

        let bridge_supported = if create_bridge("br_probe".to_string()).await {
            assert!(delete_bridge("br_probe".to_string()).await);
            true
        } else {
            false
        };

        let leaf_cfg = NetworkIfaceConfig::crate_vlan(
            "vlan400".to_string(),
            "dummy0.200.300".to_string(),
            400,
            VlanProto::Ieee8021Q,
            None,
        );
        let mut inner_cfg = NetworkIfaceConfig::crate_vlan(
            "dummy0.200.300".to_string(),
            "dummy0.200".to_string(),
            300,
            VlanProto::Ieee8021Q,
            None,
        );
        if bridge_supported {
            inner_cfg.controller_name = Some("br_lan".to_string());
        }

        let outer_cfg = NetworkIfaceConfig::crate_vlan(
            "dummy0.200".to_string(),
            "dummy0".to_string(),
            200,
            VlanProto::Ieee8021Ad,
            Some(IfaceZoneType::Wan),
        );

        let mut init_batch = vec![leaf_cfg.clone(), inner_cfg.clone(), outer_cfg.clone()];
        if bridge_supported {
            init_batch.push(NetworkIfaceConfig::crate_bridge(
                "br_lan".to_string(),
                Some(IfaceZoneType::Lan),
            ));
        }

        crate::init_devs(init_batch).await;

        let dummy0_after = get_iface_by_name("dummy0").await.expect("dummy0 still present");
        assert!(
            !matches!(dummy0_after.dev_status, DevState::Down),
            "init_devs must bring VLAN parent dummy0 UP, got {:?}",
            dummy0_after.dev_status
        );
        let outer = get_iface_by_name("dummy0.200").await.expect("outer QinQ created");
        let inner = get_iface_by_name("dummy0.200.300").await.expect("inner VLAN created");
        let leaf = get_iface_by_name("vlan400").await.expect("leaf VLAN created");
        assert_eq!(outer.peer_link_id, Some(dummy0.index));
        assert_eq!(outer.vlan_id, Some(200));
        assert_eq!(outer.vlan_protocol, Some(VlanProto::Ieee8021Ad));
        assert_eq!(inner.peer_link_id, Some(outer.index));
        assert_eq!(inner.vlan_id, Some(300));
        assert_eq!(inner.vlan_protocol, Some(VlanProto::Ieee8021Q));
        assert_eq!(leaf.peer_link_id, Some(inner.index));
        assert_eq!(leaf.vlan_id, Some(400));
        assert_eq!(leaf.vlan_protocol, Some(VlanProto::Ieee8021Q));
        if bridge_supported {
            let br_lan = get_iface_by_name("br_lan").await.expect("br_lan created");
            assert_eq!(inner.controller_id, Some(br_lan.index));
        }

        // 3. IfaceManagerService create/delete safety guardrails.
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let svc = IfaceManagerService { store: db.iface_store(), store_service: db.clone() };
        svc.manage_dev("dummy0".to_string()).await.unwrap();
        db.iface_store().upsert(outer_cfg).await.unwrap();
        db.iface_store().upsert(inner_cfg).await.unwrap();
        db.iface_store().upsert(leaf_cfg).await.unwrap();

        // Refuse deleting non-VLAN dummy0 via delete_vlan.
        assert!(matches!(
            svc.delete_vlan("dummy0".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::NotAVlan { .. }))
        ));
        // Refuse deleting outer QinQ VLAN while inner VLAN still depends on it.
        assert!(matches!(
            svc.delete_vlan("dummy0.200".to_string()).await,
            Err(IfaceError::Config(IfaceConfigError::HasChildVlans { .. }))
        ));

        // Delete leaf -> inner -> outer VLAN via service.
        svc.delete_vlan("vlan400".to_string()).await.expect("delete leaf VLAN");
        svc.delete_vlan("dummy0.200.300".to_string()).await.expect("delete inner VLAN");
        svc.delete_vlan("dummy0.200".to_string()).await.expect("delete outer VLAN");
        assert!(get_iface_by_name("vlan400").await.is_none());
        assert!(get_iface_by_name("dummy0.200.300").await.is_none());
        assert!(get_iface_by_name("dummy0.200").await.is_none());
        assert!(get_iface_by_name("dummy0").await.is_some());

        // Create and delete VLAN via IfaceManagerService::create_vlan / delete_vlan.
        svc.create_vlan(VlanCreate {
            name: "eth0_v100".to_string(),
            parent_dev_name: "dummy0".to_string(),
            vlan_id: 100,
            protocol: VlanProto::Ieee8021Q,
        })
        .await
        .expect("service create_vlan");
        assert!(get_iface_by_name("eth0_v100").await.is_some());
        assert!(svc.get_iface_config("eth0_v100".to_string()).await.unwrap().is_some());

        svc.delete_vlan("eth0_v100".to_string()).await.expect("service delete_vlan");
        assert!(get_iface_by_name("eth0_v100").await.is_none());
        assert!(svc.get_iface_config("eth0_v100".to_string()).await.unwrap().is_none());
    }
}
