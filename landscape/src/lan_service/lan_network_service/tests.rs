use std::collections::BTreeMap;

use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig};
use serde_json::json;

use super::*;

const MAC: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);

fn network(vid: u16) -> CreateLanNetworkConfig {
    serde_json::from_value(json!({"mode":{"t":"vlan_filtering","vid": vid},"enable_routing":true, "name": format!("LAN {vid}")})).unwrap()
}

async fn setup() -> LanNetworkService {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let mut port = NetworkIfaceConfig::crate_bridge("p0".into(), Some(IfaceZoneType::Lan));
    port.create_dev_type = CreateDevType::NoNeedToCreate;
    port.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
    db.iface_store().insert(port).await.unwrap();
    LanNetworkService::new(&db)
}

#[tokio::test]
async fn plan_tracks_network_ids_and_keeps_empty_lans() -> Result<()> {
    let service = setup().await;
    let mut native = service.create(network(20)).await?;
    let tagged = service.create(network(10)).await?;
    let mut empty = network(30);
    empty.mac = Some(MacAddr(2, 0, 0, 0, 0, 2));
    let empty = service.create(empty).await?;
    service.save_member(native.id, "p0".into(), false, None).await?;
    service.save_member(tagged.id, "p0".into(), true, None).await?;
    assert!(service.save_member(empty.id, "p0".into(), false, None).await.is_err());
    assert!(service.members(empty.id).await?.is_empty());
    let old = native.clone();
    native.mode = network(25).mode;
    native.name = "renamed".into();
    service.update(native).await?;
    assert!(matches!(service.update(old.clone()).await, Err(DbError::Conflict)));
    let plan = service.switch_plan(MAC).await?;
    assert_eq!(plan.vlans, BTreeMap::from([(10, None), (25, None), (30, empty.mac)]));
    assert_eq!(
        plan.ports["p0"],
        BTreeMap::from([(10, PortMode::Tagged), (25, PortMode::Untagged)])
    );
    let deleted = service.delete(old.id).await?;
    assert_eq!(deleted.iface_name, "ld_sw.25");
    assert!(service.update(old).await.is_err());
    assert_eq!(service.list().await?, vec![tagged, empty]);
    assert_eq!(
        service.switch_plan(MAC).await?.ports["p0"],
        BTreeMap::from([(10, PortMode::Tagged)])
    );
    Ok(())
}

#[tokio::test]
async fn stale_member_edits_cannot_overwrite_or_recreate() -> Result<()> {
    let service = setup().await;
    let id = service.create(network(1)).await?.id;
    let first = service.save_member(id, "p0".into(), false, None).await?;
    let edited = service.save_member(id, "p0".into(), true, Some(first.update_at)).await?;
    for version in [None, Some(first.update_at)] {
        assert!(matches!(
            service.save_member(id, "p0".into(), false, version).await,
            Err(DbError::Conflict)
        ));
    }
    assert_eq!(service.members(id).await?, vec![edited.clone()]);
    service.remove_member(id, "p0".into()).await?;
    assert!(matches!(
        service.save_member(id, "p0".into(), false, Some(edited.update_at)).await,
        Err(DbError::Conflict)
    ));
    assert!(service.members(id).await?.is_empty());
    assert!(service.switch_plan(MAC).await?.ports.is_empty());
    Ok(())
}

#[test]
fn inconsistent_snapshots_fail_before_applying_anything() {
    let lan: LanNetworkConfig = network(1).into();
    let other: LanNetworkConfig = network(2).into();
    let member = |id| LanNetworkMemberConfig {
        lan_network_id: id,
        iface_name: "p0".into(),
        tagged: false,
        update_at: 0.0,
    };
    for members in [
        vec![member(Uuid::new_v4())],
        vec![member(lan.id), member(lan.id)],
        vec![member(lan.id), member(other.id)],
    ] {
        let snapshot = LanTopology {
            networks: vec![lan.clone(), other.clone()],
            members,
        };
        assert!(build_plan(&snapshot, MAC).is_err());
    }
    let snapshot = LanTopology {
        networks: vec![lan, network(1).into()],
        members: vec![],
    };
    assert!(build_plan(&snapshot, MAC).is_err());
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a private Linux network namespace, CAP_NET_ADMIN and iproute2"]
async fn reconcile_database_in_private_netns() -> Result<()> {
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNET) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    let service = setup().await;
    let mut network = service.create(network(10)).await?;
    service.save_member(network.id, "p0".into(), false, None).await?;
    assert!(lan_switch::snapshot().await?.is_none());
    assert!(service.reconcile(MAC).await?.missing_ifaces.contains("p0"));
    assert!(
        std::process::Command::new("ip")
            .args(["link", "add", "p0", "type", "dummy"])
            .status()?
            .success()
    );
    let other = service.clone();
    let (a, b) = tokio::try_join!(service.reconcile(MAC), other.reconcile(MAC))?;
    assert_ne!(a.changed, b.changed);
    assert_eq!(a.state, b.state);
    assert!(a.state.ports["p0"].vlans.contains_key(&10));
    network.mode = super::tests::network(11).mode;
    let id = network.id;
    service.update(network).await?;
    let updated = service.reconcile(MAC).await?;
    assert!(updated.state.ports["p0"].vlans.contains_key(&11));
    assert!(!updated.state.interfaces.contains_key(&10));
    service.delete(id).await?;
    let empty = service.reconcile(MAC).await?;
    assert!(empty.state.interfaces.is_empty() && empty.state.ports.is_empty());
    assert!(!service.reconcile(MAC).await?.changed);
    Ok(())
}

#[test]
fn bridge_identity_survives_restart() -> Result<()> {
    let home = std::env::temp_dir().join(Uuid::new_v4().to_string());
    std::fs::create_dir(&home)?;
    let mac = bridge_mac(&home)?;
    assert!(mac.is_local() && mac.is_unicast());
    assert_eq!(mac, bridge_mac(&home)?);
    std::fs::remove_dir_all(home)?;
    Ok(())
}

fn ip(command: &str) {
    let output =
        std::process::Command::new("ip").args(command.split_ascii_whitespace()).output().unwrap();
    assert!(output.status.success(), "{command}: {}", String::from_utf8_lossy(&output.stderr));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, /dev/net/tun and iproute2 in a private network namespace"]
async fn incompatible_direct_lan_is_isolated_and_recovers_on_replacement() -> Result<()> {
    use landscape_common::error::LdApiErrorInfo;
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    let direct = |name: &str, routing: bool| -> CreateLanNetworkConfig {
        serde_json::from_value(json!({
            "mode": {"t":"interface","iface_name":name}, "enable_routing":routing
        }))
        .unwrap()
    };
    ip("link add p0 type dummy");
    ip("link set p0 up");
    let good = service.create(direct("p0", true)).await?;
    ip("tuntap add dev tun0 mode tun");
    let err = service.create(direct("tun0", false)).await.unwrap_err();
    assert_eq!(err.error_id(), "lan_network.unsupported_interface");
    let mut edit = good.clone();
    edit.mode = direct("tun0", true).mode;
    assert_eq!(service.update(edit).await.unwrap_err().error_id(), err.error_id());
    assert_eq!(service.get(good.id).await?, good);

    // Simulate a migrated binding, including the routing-disabled case.
    let saved = service.networks.insert(direct("tun0", false).into()).await?.new;
    let boot = service.initialize(MAC).await?.unwrap();
    assert!(boot.missing_ifaces.is_empty());
    assert!(boot.state.unsupported_ifaces.contains("tun0"));
    assert!(boot.state.gateway(&saved).is_none());
    let index = boot.state.gateway(&good).unwrap().index;
    assert_eq!(service.get(saved.id).await?, saved);
    service.delete(saved.id).await?;

    // An offline interface may be configured before its link type is known.
    ip("tuntap del dev tun0 mode tun");
    let offline = service.create(direct("tun0", true)).await?;
    assert!(service.reconcile(MAC).await?.missing_ifaces.contains("tun0"));
    ip("tuntap add dev tun0 mode tun");
    let networks = service.list().await?;
    let live = lan_switch::live_lans(&networks).await?.unwrap();
    assert!(live.unsupported_ifaces.contains("tun0"));
    let update = service.reconcile(MAC).await?;
    assert_eq!(update.state, live);
    assert!(update.missing_ifaces.is_empty());
    let members = build_member_configs(&live, &networks)?;
    assert_eq!(members.keys().copied().collect::<Vec<_>>(), vec![index]);

    // TAP and TUN share a driver. Only TAP carries Ethernet frames.
    ip("tuntap del dev tun0 mode tun");
    ip("tuntap add dev tun0 mode tap");
    let restored = service.reconcile(MAC).await?;
    assert!(restored.state.unsupported_ifaces.is_empty());
    assert!(restored.state.gateway(&offline).is_some());
    assert_eq!(restored.state.gateway(&good).unwrap().index, index);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn direct_lan_checks_external_vlan_parent_on_create_and_update() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    let mut wan = NetworkIfaceConfig::crate_bridge("wan0".into(), Some(IfaceZoneType::Wan));
    wan.create_dev_type = CreateDevType::NoNeedToCreate;
    wan.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
    service.ifaces.insert(wan).await?;
    ip("link add wan0 type dummy");
    ip("link add p0 type dummy");
    ip("link add link wan0 name blocked type vlan id 41");
    ip("link add link p0 name allowed type vlan id 41");
    let direct = |name: &str| -> CreateLanNetworkConfig {
        serde_json::from_value(json!({"mode":{"t":"interface","iface_name":name}})).unwrap()
    };
    assert!(service.create(direct("blocked")).await.is_err());
    let mut lan = service.create(direct("allowed")).await?;
    lan.mode = direct("blocked").mode;
    assert!(service.update(lan.clone()).await.is_err());
    assert_eq!(service.get(lan.id).await?.iface_name(), "allowed");
    assert!(service.ifaces.find_by_id("allowed".into()).await?.is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn startup_uses_network_members_and_only_creates_svis() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let service = LanNetworkService::new(&db);
    assert!(service.initialize(MAC).await?.is_none());
    let office = service.create(network(10)).await?;
    let guest = service.create(network(20)).await?;
    let mut port = NetworkIfaceConfig::crate_bridge("p0".into(), Some(IfaceZoneType::Lan));
    port.create_dev_type = CreateDevType::NoNeedToCreate;
    port.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
    db.iface_store().insert(port).await?;
    service.save_member(office.id, "p0".into(), false, None).await?;
    service.save_member(guest.id, "p0".into(), true, None).await?;
    ip("link add p0 type dummy");
    let update = service.initialize(MAC).await?.unwrap();
    assert_eq!(update.state.ports["p0"].vlans.len(), 2);
    assert_eq!(update.state.interfaces.len(), 2);
    assert!(crate::get_iface_by_name(&office.name).await.is_none());
    assert!(crate::addresses_by_iface_name("ld_sw".into()).await.is_empty());
    assert_eq!(db.lan_network_store().iface_for_network(office.id).await?, "ld_sw.10");
    assert!(!service.initialize(MAC).await?.unwrap().changed);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn hotplug_restores_vlan_member_after_parent_appears() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let service = LanNetworkService::new(&db);
    let office = service.create(network(30)).await?;
    db.iface_store()
        .insert(NetworkIfaceConfig::create_vlan(
            "p0.10".into(),
            "p0".into(),
            10,
            Some(IfaceZoneType::Lan),
        ))
        .await?;
    service.save_member(office.id, "p0.10".into(), false, None).await?;
    let mut external =
        NetworkIfaceConfig::create_vlan("p0.20".into(), "p0".into(), 20, Some(IfaceZoneType::Lan));
    external.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
    db.iface_store().insert(external).await?;
    service.save_member(office.id, "p0.20".into(), false, None).await?;
    let boot = service.initialize(MAC).await?.unwrap();
    assert!(boot.missing_ifaces.contains("p0.10"));
    ip("link add p0 type dummy");
    ip("link set p0 up");
    let restored = service.reconcile(MAC).await?;
    assert!(restored.missing_ifaces.contains("p0.20"));
    assert!(crate::get_iface_by_name("p0.20").await.is_none());
    assert!(restored.state.ports["p0.10"].vlans.contains_key(&30));
    assert!(!restored.state.ports.contains_key("p0"));
    assert_eq!(boot.state.interfaces, restored.state.interfaces);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, a private network namespace and iproute2"]
async fn upgrade_keeps_original_bridges_and_direct_nics() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("upgrade.sqlite");
    landscape_database::lan_network::test_support::create_legacy_lan_db(&path).await?;
    for name in ["br_lan", "other"] {
        ip(&format!("link add {name} type bridge"));
        ip(&format!("link set {name} up"));
    }
    for port in ["p0", "p1", "p2", "foreign"] {
        ip(&format!("link add {port} type dummy"));
        ip(&format!("link set {port} up"));
    }
    ip("link set p0 master br_lan");
    ip("link set p1 master other");
    ip("link set foreign master br_lan");
    ip("addr add 10.0.1.1/24 dev br_lan");
    ip("addr add 10.0.2.1/24 dev p2");
    ip("addr add 10.0.3.1/24 dev p2");

    // The registered p1 belongs to an unrelated bridge. Do not steal it.
    let other = crate::get_iface_by_name("other").await.unwrap().index;
    let foreign = crate::get_iface_by_name("foreign").await.unwrap().index;
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let service = LanNetworkService::new(&db);
    let mut lan = service.list().await?.into_iter().find(|n| n.name == "br_lan").unwrap();
    lan.name = "renamed".into();
    let lan = service.update(lan).await?;
    let old = crate::get_iface_by_name("br_lan").await.unwrap().index;
    assert!(service.initialize(MAC).await.is_err());
    assert!(service.networks.pending_legacy_bridges().await?.contains_key(&lan.id));
    assert_eq!(crate::get_iface_by_name("other").await.unwrap().index, other);
    ip("link set p1 nomaster");
    for _ in 0..2 {
        let update = service.initialize(MAC).await?.unwrap();
        assert!(lan_switch::snapshot().await?.is_none());
        assert_eq!(update.state.gateway(&lan).unwrap().index, old);
        let live = crate::get_iface_by_name("foreign").await.unwrap();
        assert_eq!(live.index, foreign);
        assert_eq!(live.controller_id, Some(old));
        assert!(crate::get_iface_by_name("cold").await.is_some());
        let configs = build_member_configs(&update.state, &service.list().await?)?;
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[&old].native.unwrap().lan_vid, 0);
        assert_eq!(configs[&old].native.unwrap().svi_ifindex, old);
    }
    assert!(service.networks.pending_legacy_bridges().await?.is_empty());

    // Neither the migrated bridge nor an external replacement becomes ours.
    assert!(!service.reconcile(MAC).await?.state.ports["br_lan"].managed_bridge);
    ip("link del br_lan");
    ip("link add br_lan type bridge");
    ip("link set foreign master br_lan");
    let replacement = crate::get_iface_by_name("br_lan").await.unwrap().index;
    let restarted = LanNetworkService::new(&db);
    let update = restarted.initialize(MAC).await?.unwrap();
    assert_eq!(update.state.gateway(&lan).unwrap().index, replacement);
    assert!(!update.state.ports["br_lan"].managed_bridge);
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, Some(replacement));
    restarted.delete(lan.id).await?;
    restarted.reconcile(MAC).await?;
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, None);
    assert_eq!(crate::get_iface_by_name("foreign").await.unwrap().controller_id, Some(replacement));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn member_configs_use_live_svis_and_only_enabled_routes() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    ip("link add p0 type dummy");

    for vid in (1..=9).rev() {
        let mut lan = network(vid);
        lan.mac = Some(MacAddr(2, 0, 0, 0, 1, vid as u8));
        let lan = service.create(lan).await?;
        service.save_member(lan.id, "p0".into(), vid != 1, None).await?;
    }
    let state = service.initialize(MAC).await?.unwrap().state;
    let mut networks = service.list().await?;
    let index = state.ports["p0"].link.index;
    let configs = build_member_configs(&state, &networks)?;
    assert_eq!(configs.len(), 1);
    let config = configs[&index];
    assert_eq!(config.native.unwrap().lan_vid, 1);
    for (idx, slot) in config.tagged.iter().enumerate() {
        let vid = idx as u16 + 2;
        let ctx = slot.unwrap();
        assert_eq!(ctx.lan_vid, vid);
        assert_eq!(ctx.svi_ifindex, state.interfaces[&vid].index);
        assert_eq!(ctx.gateway_mac, state.interfaces[&vid].mac);
    }
    networks[0].enable_routing = false;
    networks.pop();
    let config = build_member_configs(&state, &networks)?[&index];
    assert!(config.native.is_none() && config.tagged[7].is_none());
    assert!(build_member_configs(&state, &[])?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn upgrade_removes_only_configured_members_on_reused_bridge() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("upgrade.sqlite");
    landscape_database::lan_network::test_support::create_legacy_lan_db(&path).await?;
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let service = LanNetworkService::new(&db);
    let lan = service.list().await?.into_iter().find(|n| n.name == "br_lan").unwrap();
    ip("link add br_lan type bridge");
    for name in ["p0", "p1", "foreign"] {
        ip(&format!("link add {name} type dummy"));
        ip(&format!("link set {name} master br_lan"));
    }
    let index = crate::get_iface_by_name("br_lan").await.unwrap().index;
    service.remove_member(lan.id, "p0".into()).await?;
    // Reconciliation can apply an explicit removal without claiming the bridge.
    assert!(!service.reconcile(MAC).await?.state.ports["br_lan"].managed_bridge);
    assert!(service.networks.pending_detaches().await?.is_empty());
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, None);
    service.initialize(MAC).await?;
    assert!(service.networks.pending_detaches().await?.is_empty());
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, None);
    for name in ["p1", "foreign"] {
        assert_eq!(crate::get_iface_by_name(name).await.unwrap().controller_id, Some(index));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn import_before_first_adoption_checks_original_network_and_bridge_name() -> Result<()> {
    use landscape_common::domain::init::InitConfig;
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    for external in [false, true] {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("upgrade.sqlite");
        landscape_database::lan_network::test_support::create_legacy_lan_db(&path).await?;
        let db = LandscapeDBServiceProvider::file_test_db(&path).await;
        let service = LanNetworkService::new(&db);
        let mut old = service.list().await?.into_iter().find(|n| n.name == "br_lan").unwrap();
        ip("link add br_lan type bridge");
        ip("link add p0 type dummy");
        ip("link set p0 master br_lan");
        let index = crate::get_iface_by_name("br_lan").await.unwrap().index;
        let mut snapshot = InitConfig::default();
        if external {
            old.id = Uuid::new_v4();
            old.mode =
                LanNetworkMode::Interface { iface_name: "br_lan".into(), create_bridge: false };
            snapshot.lan_networks.push(old);
        }
        db.truncate_and_fit_from(Some(snapshot)).await?;
        service.initialize(MAC).await?;
        assert_eq!(
            crate::get_iface_by_name("p0").await.unwrap().controller_id,
            external.then_some(index)
        );
        assert!(service.networks.pending_detaches().await?.is_empty());
        assert!(service.networks.pending_legacy_bridges().await?.is_empty());
        ip("link del p0");
        ip("link del br_lan");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires BPF, CAP_NET_ADMIN, a private network namespace and iproute2"]
async fn member_tc_tracks_route_changes_and_link_recreation() -> Result<()> {
    fn tc(args: &str) -> String {
        let out = std::process::Command::new("tc").args(args.split_whitespace()).output().unwrap();
        assert!(out.status.success(), "{args}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
    fn ids(name: &str) -> Vec<u64> {
        let output = tc(&format!("-j -d filter show dev {name} ingress"));
        let filters: Vec<serde_json::Value> = serde_json::from_str(&output).unwrap();
        filters.iter().filter_map(|f| f["options"]["prog"]["id"].as_u64()).collect()
    }

    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let service = LanNetworkService::new(&db);
    let home = service.create(network(10)).await?;
    let guest = service.create(network(20)).await?;
    for name in ["p0", "p1"] {
        let mut iface = NetworkIfaceConfig::crate_bridge(name.into(), Some(IfaceZoneType::Lan));
        iface.create_dev_type = CreateDevType::NoNeedToCreate;
        iface.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
        db.iface_store().insert(iface).await?;
        service.save_member(home.id, name.into(), false, None).await?;
        ip(&format!("link add {name} type dummy"));
    }
    service.save_member(guest.id, "p0".into(), true, None).await?;
    let mut networks = service.list().await?;
    let state = service.initialize(MAC).await?.unwrap().state;
    let root = "/sys/fs/bpf/landscape";
    std::fs::create_dir_all(root)?;
    let pins = tempfile::Builder::new().prefix("test-lan-member-").tempdir_in(root)?;
    let space = pins.path().file_name().unwrap().to_str().unwrap();
    let rt = landscape_ebpf::runtime::EbpfRuntime::init(space, None)?;
    let mut manager = LanMemberManager::default();
    // One unavailable member must not block the others. Retry on a fresh snapshot.
    let mut stale = state.clone();
    stale.ports.get_mut("p0").unwrap().link.index = 99999;
    assert!(manager.reconcile(&rt, &stale, &networks).is_err());
    let healthy = ids("p1");
    assert_eq!(healthy.len(), 1);
    manager.reconcile(&rt, &state, &networks)?;
    assert_eq!(ids("p1"), healthy);
    let p0 = ids("p0");
    let p1 = ids("p1");
    assert_eq!((p0.len(), p1.len()), (1, 1));
    assert!(ids("ld_sw").is_empty() && ids("ld_sw.10").is_empty());
    manager.reconcile(&rt, &state, &networks)?;
    assert_eq!(ids("p0"), p0);

    networks[1].enable_routing = false;
    manager.reconcile(&rt, &state, &networks)?;
    assert_eq!(ids("p0").len(), 1);
    assert_ne!(ids("p0"), p0);
    assert_eq!(ids("p1"), p1);
    networks[0].enable_routing = false;
    manager.reconcile(&rt, &state, &networks)?;
    assert!(ids("p0").is_empty() && ids("p1").is_empty());

    // A lost clsact or a recreated device must be repaired even with identical LANs.
    networks[0].enable_routing = true;
    manager.reconcile(&rt, &state, &networks)?;
    tc("qdisc del dev p0 clsact");
    assert!(manager.needs_repair());
    manager.reconcile(&rt, &state, &networks)?;
    assert_eq!(ids("p0").len(), 1);
    let stable = ids("p1");
    ip("link del p0");
    let current = crate::netlink::lan_switch::snapshot().await?;
    let missing = service.reconcile_live(MAC, &rt, &mut manager, current.as_ref()).await?;
    manager.reconcile(&rt, &missing.state, &networks)?;
    assert!(!manager.needs_repair());
    ip("link add p0 type dummy");
    let current = crate::netlink::lan_switch::snapshot().await?;
    let restored = service.reconcile_live(MAC, &rt, &mut manager, current.as_ref()).await?.state;
    assert_ne!(state.ports["p0"].link.index, restored.ports["p0"].link.index);
    manager.reconcile(&rt, &restored, &networks)?;
    assert_eq!(ids("p0").len(), 1);
    assert_eq!(ids("p1"), stable);

    service.remove_member(home.id, "p0".into()).await?;
    let index = restored.ports["p0"].link.index;
    let before = restored.vmac_topology();
    assert_eq!(before.members.get(&(10, index)), Some(&false));
    assert_eq!(before.members.get(&(20, index)), Some(&true));
    let updated = service.reconcile_live(MAC, &rt, &mut manager, Some(&restored)).await?.state;
    // Even before installing replacement filters the retired exit must be gone.
    assert!(ids("p0").is_empty());
    assert!(!updated.vmac_topology().members.contains_key(&(10, index)));
    assert_eq!(updated.vmac_topology().members.get(&(20, index)), Some(&true));
    manager.reconcile(&rt, &updated, &networks)?;
    assert!(ids("p0").is_empty());
    assert_eq!(ids("p1"), stable);
    manager.clear();
    assert!(ids("p1").is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN and iproute2 in a private network namespace"]
async fn external_bridge_and_its_ports_survive_lan_removal() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    ip("link add docker0 type bridge");
    ip("link set docker0 up");
    ip("link add outside type dummy");
    ip("link set outside master docker0");
    let service = setup().await;
    let config = |create_bridge| {
        serde_json::from_value(json!({"mode":{"t":"interface","iface_name":"docker0","create_bridge":create_bridge},"enable_routing":true})).unwrap()
    };
    assert!(service.create(config(true)).await.is_err());
    let lan = service.create(config(false)).await?;
    let index = crate::get_iface_by_name("docker0").await.unwrap().index;
    let state = service.initialize(MAC).await?.unwrap().state;
    assert_eq!(state.gateway(&lan).unwrap().index, index);
    let configs = build_member_configs(&state, &service.list().await?)?;
    assert_eq!(configs[&index].native.unwrap().svi_ifindex, index);
    assert!(lan_switch::snapshot().await?.is_none());
    service.delete(lan.id).await?;
    service.reconcile(MAC).await?;
    assert_eq!(crate::get_iface_by_name("docker0").await.unwrap().index, index);
    let ports =
        std::process::Command::new("ip").args(["link", "show", "master", "docker0"]).output()?;
    assert!(String::from_utf8(ports.stdout)?.contains("outside"));
    Ok(())
}

fn managed_bridge(name: &str) -> CreateLanNetworkConfig {
    serde_json::from_value(json!({"mode":{"t":"interface","iface_name":name,"create_bridge":true}}))
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn existing_bridge_keeps_its_group_mac_and_foreign_members() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    ip("link add br-shared address 02:00:00:00:00:42 type bridge");
    ip("link set br-shared group 77");
    ip("link add outside type dummy");
    ip("link set outside master br-shared");
    ip("link add p0 type dummy");
    let original = crate::get_iface_by_name("br-shared").await.unwrap();
    let mut config = managed_bridge("br-shared");
    config.mac = Some(MAC);
    let lan = service.create(config).await?;
    service.save_member(lan.id, "p0".into(), false, None).await?;
    let update = service.initialize(MAC).await?.unwrap();
    let link = update.state.gateway(&lan).unwrap();
    assert_eq!(link.index, original.index);
    assert_eq!(Some(link.mac), original.mac);
    assert!(link.up);
    assert!(update.state.gateway_mac_matches(&lan, MAC));
    assert!(!service.reconcile(MAC).await?.changed);
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, Some(original.index));
    service.delete(lan.id).await?;
    service.reconcile(MAC).await?;
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, None);
    assert_eq!(
        crate::get_iface_by_name("outside").await.unwrap().controller_id,
        Some(original.index)
    );
    ip("link del outside");
    service.reconcile(MAC).await?;
    let output =
        std::process::Command::new("ip").args(["-o", "link", "show", "group", "77"]).output()?;
    assert!(String::from_utf8(output.stdout)?.contains("br-shared"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn bridge_ownership_is_checked_again_after_creation() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    ip("link add notbridge type dummy");
    assert!(service.create(managed_bridge("notbridge")).await.is_err());
    let lan = service.create(managed_bridge("office")).await?;
    let state = service.reconcile(MAC).await?.state;
    assert!(state.ports["office"].managed_bridge);
    let index = state.gateway(&lan).unwrap().index;
    ip("link set office group 0");
    assert!(!service.reconcile(MAC).await?.state.ports["office"].managed_bridge);
    service.delete(lan.id).await?;
    service.reconcile(MAC).await?;
    assert_eq!(crate::get_iface_by_name("office").await.unwrap().index, index);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn managed_bridge_preserves_foreign_ports_across_moves_restart_and_removal() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    ip("link add p0 type dummy");
    let lan = service.create(managed_bridge("office")).await?;
    let second = service.create(managed_bridge("guest")).await?;
    let member = service.save_member(lan.id, "p0".into(), false, None).await?;
    service.reconcile(MAC).await?;
    let office = crate::get_iface_by_name("office").await.unwrap().index;
    ip("link add veth123 type veth peer name peer");
    ip("link set veth123 master office");
    assert!(!service.reconcile(MAC).await?.changed);
    assert!(service.delete(lan.id).await.err().unwrap().to_string().contains("veth123"));
    let mut rename = lan.clone();
    rename.mode = managed_bridge("renamed").mode;
    assert!(service.update(rename).await.is_err());
    assert_eq!(service.get(lan.id).await?, lan);
    service
        .replace_iface_memberships(
            "p0",
            &BTreeMap::from([(lan.id, member.update_at)]),
            &BTreeMap::from([(second.id, false)]),
        )
        .await?;
    // Restart between committing the move and touching the kernel.
    let service = LanNetworkService::new(&service.db);
    service.initialize(MAC).await?;
    assert!(service.networks.pending_detaches().await?.is_empty());
    let guest = crate::get_iface_by_name("guest").await.unwrap().index;
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, Some(guest));
    assert_eq!(crate::get_iface_by_name("veth123").await.unwrap().controller_id, Some(office));
    service.remove_member(second.id, "p0".into()).await?;
    ip("link set p0 nomaster");
    ip("link set p0 master office");
    service.reconcile(MAC).await?;
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, Some(office));
    // Simulate an out-of-band change (e.g. a snapshot replacement) bypassing API checks.
    service.networks.delete_network(lan.id).await?;
    service.reconcile(MAC).await?;
    assert_eq!(crate::get_iface_by_name("veth123").await.unwrap().controller_id, Some(office));
    ip("link set p0 nomaster");
    ip("link del veth123");
    service.reconcile(MAC).await?;
    assert!(crate::get_iface_by_name("office").await.is_none());
    service.save_member(second.id, "p0".into(), false, None).await?;
    service.reconcile(MAC).await?;
    service.delete(second.id).await?;
    service.reconcile(MAC).await?;
    assert!(crate::get_iface_by_name("guest").await.is_none());
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, None);
    Ok(())
}

#[tokio::test]
async fn container_managed_lan_rejects_public_delete_and_mode_or_routing_changes() -> Result<()> {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::domain::lan::network::{
        CreateLanNetworkConfig, LanNetworkMode, LanNetworkSource, error::LanNetworkConfigError,
    };

    let service = setup().await;
    let created = service
        .create_container_network_lan(CreateLanNetworkConfig {
            name: "container-net".into(),
            mode: LanNetworkMode::Interface {
                iface_name: "br-ldtest".into(),
                create_bridge: false,
            },
            enable_routing: true,
            mac: None,
            source: LanNetworkSource::Container,
        })
        .await?;
    assert_eq!(created.source, LanNetworkSource::Container);

    // Any public update (including rename) on a container-managed LAN is rejected.
    let mut rename = created.clone();
    rename.name = "container-net-renamed".into();
    assert!(matches!(
        service.update(rename).await.unwrap_err(),
        DbError::Validation(ServiceConfigError::LanNetwork(
            LanNetworkConfigError::ManagedByContainer { .. }
        ))
    ));

    // Container lifecycle update succeeds.
    let mut sync_rename = created.clone();
    sync_rename.name = "container-net-renamed".into();
    let renamed = service.update_container_network_lan(sync_rename).await?;
    assert_eq!(renamed.name, "container-net-renamed");
    assert_eq!(renamed.source, LanNetworkSource::Container);

    // Public delete is rejected; container lifecycle delete succeeds.
    assert!(matches!(
        service.delete(renamed.id).await,
        Err(DbError::Validation(ServiceConfigError::LanNetwork(
            LanNetworkConfigError::ManagedByContainer { .. }
        )))
    ));
    service.delete_container_network_lan(renamed.id).await?;
    assert!(service.list().await?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn switch_detaches_unconfigured_ports_on_reconcile_and_startup() -> Result<()> {
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    ip("link add p0 type dummy");
    let first = service.create(network(10)).await?;
    let second = service.create(network(20)).await?;
    service.save_member(first.id, "p0".into(), false, None).await?;
    service.save_member(second.id, "p0".into(), true, None).await?;
    service.reconcile(MAC).await?;
    service.delete(first.id).await?;
    assert!(service.networks.pending_detaches().await?.is_empty());
    let state = service.reconcile(MAC).await?.state;
    assert_eq!(state.ports["p0"].vlans.len(), 1);
    assert!(state.ports["p0"].vlans.contains_key(&20));
    service.remove_member(second.id, "p0".into()).await?;
    service.save_member(second.id, "p0".into(), true, None).await?;
    assert!(!service.reconcile(MAC).await?.changed);
    ip("link add unknown type veth peer name peer");
    let index = crate::get_iface_by_name("unknown").await.unwrap().index;
    for startup in [false, true] {
        ip("link set unknown master ld_sw");
        let update = if startup {
            service.initialize(MAC).await?.unwrap()
        } else {
            service.reconcile(MAC).await?
        };
        assert!(update.changed);
        assert_eq!(update.state, state);
        let live = crate::get_iface_by_name("unknown").await.unwrap();
        assert_eq!(live.index, index);
        assert_eq!(live.controller_id, None);
        assert!(!service.reconcile(MAC).await?.changed);
    }
    service.remove_member(second.id, "p0".into()).await?;
    assert!(service.networks.pending_detaches().await?.is_empty());
    service.initialize(MAC).await?;
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, None);
    Ok(())
}
