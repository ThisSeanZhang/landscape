use std::collections::BTreeMap;

use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig};
use serde_json::json;

use super::*;

const MAC: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);

fn network(vid: u16) -> CreateLanNetworkConfig {
    serde_json::from_value(json!({"vid": vid, "name": format!("LAN {vid}")})).unwrap()
}

async fn setup() -> LanNetworkService {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let mut port = NetworkIfaceConfig::crate_bridge("p0".into(), Some(IfaceZoneType::Lan));
    port.create_dev_type = CreateDevType::NoNeedToCreate;
    db.iface_store().checked_upsert(port).await.unwrap();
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
    native.vid = 25;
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
        assert!(build_plan(snapshot, MAC).is_err());
    }
    let snapshot = LanTopology {
        networks: vec![lan, network(1).into()],
        members: vec![],
    };
    assert!(build_plan(snapshot, MAC).is_err());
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
    network.vid = 11;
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
    db.iface_store().checked_upsert(port).await?;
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
        .checked_upsert(NetworkIfaceConfig::create_vlan(
            "p0.10".into(),
            "p0".into(),
            10,
            Some(IfaceZoneType::Lan),
        ))
        .await?;
    service.save_member(office.id, "p0.10".into(), false, None).await?;
    let boot = service.initialize(MAC).await?.unwrap();
    assert!(boot.missing_ifaces.contains("p0.10"));
    ip("link add p0 type dummy");
    ip("link set p0 up");
    let restored = service.reconcile(MAC).await?;
    assert!(restored.missing_ifaces.is_empty());
    assert!(restored.state.ports["p0.10"].vlans.contains_key(&30));
    assert!(!restored.state.ports.contains_key("p0"));
    assert_eq!(boot.state.interfaces, restored.state.interfaces);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, a private network namespace and iproute2"]
async fn upgrade_moves_only_recorded_ports_and_keeps_gateway_across_restart() -> Result<()> {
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
    assert!(lan_switch::snapshot().await?.is_none());
    assert_eq!(crate::get_iface_by_name("p0").await.unwrap().controller_id, Some(old));
    assert!(
        db.lan_network_store().pending_handover().await?.unwrap().bridges.contains_key("br_lan")
    );
    drop((db, service));
    assert_eq!(crate::get_iface_by_name("p1").await.unwrap().controller_id, Some(other));
    ip("link set p1 master br_lan");
    // The unregistered port stays on br_lan until the kernel deletes the bridge.
    assert_eq!(crate::get_iface_by_name("foreign").await.unwrap().controller_id, Some(old));

    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let service = LanNetworkService::new(&db);
    let update = service.initialize(MAC).await?.unwrap();
    assert!(crate::get_iface_by_name("br_lan").await.is_none());
    assert!(crate::get_iface_by_name("cold").await.is_none());
    let released = crate::get_iface_by_name("foreign").await.unwrap();
    assert_eq!(released.index, foreign);
    assert_eq!(released.controller_id, None);
    assert!(!update.state.ports.contains_key("foreign"));
    assert_eq!(crate::get_iface_by_name("other").await.unwrap().index, other);
    for name in ["p0", "p1"] {
        assert!(update.state.ports[name].vlans.contains_key(&lan.vid));
    }
    for dhcp in db.dhcp_v4_server_store().list().await? {
        let name = db.lan_network_store().iface_for_network(dhcp.lan_network_id).await?;
        assert!(
            crate::addresses_by_iface_name(name)
                .await
                .iter()
                .any(|a| a.address == dhcp.config.server_ip_addr)
        );
    }
    let addrs = crate::addresses_by_iface_name("p2".into()).await;
    assert!(addrs.iter().any(|a| a.address.to_string() == "10.0.3.1"));
    assert!(!addrs.iter().any(|a| a.address.to_string() == "10.0.2.1"));
    assert!(db.route_lan_service_store().find_by_id(lan.id).await?.unwrap().enable);
    assert!(db.lan_network_store().pending_handover().await?.is_none());
    assert!(!service.initialize(MAC).await?.unwrap().changed);
    // Never take ownership again, even if the same names appear.
    ip("link add br_lan type bridge");
    ip("link set p0 master br_lan");
    assert!(service.initialize(MAC).await.is_err());
    assert_ne!(
        crate::get_iface_by_name("p0").await.unwrap().controller_id,
        Some(update.state.bridge.index)
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN, private network namespace and iproute2"]
async fn member_configs_use_live_svis_and_only_enabled_routes() -> Result<()> {
    use landscape_common::domain::lan::route::RouteLanServiceConfig;
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let service = setup().await;
    ip("link add p0 type dummy");
    let mut routes = Vec::new();
    for vid in (1..=9).rev() {
        let mut lan = network(vid);
        lan.mac = Some(MacAddr(2, 0, 0, 0, 1, vid as u8));
        let lan = service.create(lan).await?;
        service.save_member(lan.id, "p0".into(), vid != 1, None).await?;
        routes.push(RouteLanServiceConfig {
            lan_network_id: lan.id,
            enable: true,
            update_at: 0.,
            static_routes: None,
        });
    }
    let state = service.initialize(MAC).await?.unwrap().state;
    let networks = service.list().await?;
    let index = state.ports["p0"].link.index;
    let configs = build_member_configs(&state, &networks, &routes)?;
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
    routes[0].enable = false;
    routes.pop();
    let config = build_member_configs(&state, &networks, &routes)?[&index];
    assert!(config.native.is_none() && config.tagged[7].is_none());
    assert!(build_member_configs(&state, &networks, &[])?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires BPF, CAP_NET_ADMIN, a private network namespace and iproute2"]
async fn member_tc_tracks_route_changes_and_link_recreation() -> Result<()> {
    use landscape_common::domain::lan::route::RouteLanServiceConfig;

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
        db.iface_store().checked_upsert(iface).await?;
        service.save_member(home.id, name.into(), false, None).await?;
        ip(&format!("link add {name} type dummy"));
    }
    service.save_member(guest.id, "p0".into(), true, None).await?;
    let mut routes = [home.id, guest.id].map(|lan_network_id| RouteLanServiceConfig {
        lan_network_id,
        enable: true,
        static_routes: None,
        update_at: 0.,
    });
    let networks = service.list().await?;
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
    assert!(manager.reconcile(&rt, &stale, &networks, &routes).is_err());
    let healthy = ids("p1");
    assert_eq!(healthy.len(), 1);
    manager.reconcile(&rt, &state, &networks, &routes)?;
    assert_eq!(ids("p1"), healthy);
    let p0 = ids("p0");
    let p1 = ids("p1");
    assert_eq!((p0.len(), p1.len()), (1, 1));
    assert!(ids("ld_sw").is_empty() && ids("ld_sw.10").is_empty());
    manager.reconcile(&rt, &state, &networks, &routes)?;
    assert_eq!(ids("p0"), p0);

    routes[1].enable = false;
    manager.reconcile(&rt, &state, &networks, &routes)?;
    assert_eq!(ids("p0").len(), 1);
    assert_ne!(ids("p0"), p0);
    assert_eq!(ids("p1"), p1);
    routes[0].enable = false;
    manager.reconcile(&rt, &state, &networks, &routes)?;
    assert!(ids("p0").is_empty() && ids("p1").is_empty());

    // A lost clsact or a recreated device must be repaired even with identical LANs.
    routes[0].enable = true;
    manager.reconcile(&rt, &state, &networks, &routes)?;
    tc("qdisc del dev p0 clsact");
    assert!(manager.needs_repair());
    manager.reconcile(&rt, &state, &networks, &routes)?;
    assert_eq!(ids("p0").len(), 1);
    let stable = ids("p1");
    ip("link del p0");
    let current = crate::netlink::lan_switch::snapshot().await?;
    let missing = service.reconcile_live(MAC, &rt, &mut manager, current.as_ref()).await?;
    manager.reconcile(&rt, &missing.state, &networks, &routes)?;
    assert!(!manager.needs_repair());
    ip("link add p0 type dummy");
    let current = crate::netlink::lan_switch::snapshot().await?;
    let restored = service.reconcile_live(MAC, &rt, &mut manager, current.as_ref()).await?.state;
    assert_ne!(state.ports["p0"].link.index, restored.ports["p0"].link.index);
    manager.reconcile(&rt, &restored, &networks, &routes)?;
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
    manager.reconcile(&rt, &updated, &networks, &routes)?;
    assert!(ids("p0").is_empty());
    assert_eq!(ids("p1"), stable);
    manager.clear();
    assert!(ids("p1").is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires CAP_NET_ADMIN and a private network namespace"]
async fn static_routes_follow_the_network_vid_after_svi_recreation() -> Result<()> {
    use crate::lan_service::lan_route_service::RouteLanService;
    use crate::sys_service::route::IpRouteService;
    use landscape_common::domain::lan::route::{
        RouteLanServiceConfig, StaticRouteConfig, dataplane::NoopLanRouteDataplane,
    };
    use landscape_common::route::dataplane::NoopRouteTableDataplane;
    use landscape_common::service::manager::ServiceStarterTrait;

    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let service = LanNetworkService::new(&db);
    let mut lan = service.create(network(10)).await?;
    let routes = IpRouteService::new(Arc::new(NoopRouteTableDataplane));
    let starter = RouteLanService::new(
        db.lan_network_store(),
        routes.clone(),
        Arc::new(NoopLanRouteDataplane),
    );
    let config = RouteLanServiceConfig {
        lan_network_id: lan.id,
        enable: true,
        update_at: 0.0,
        static_routes: Some(vec![StaticRouteConfig {
            next_hop: "192.168.1.2".parse()?,
            subnet: "10.20.0.0".parse()?,
            sub_prefix: 16,
        }]),
    };
    for vid in [10, 20] {
        if vid != lan.vid {
            lan.vid = vid;
            service.update(lan.clone()).await?;
        }
        let update = service.reconcile(MAC).await?;
        let status = starter.start(config.clone()).await;
        let published = routes.get_all_ipv4_lan_routes().await;
        status.wait_stop().await;
        let route = &published[&format!("ld_sw.{vid}-static")][0];
        assert_eq!(route.vid, Some(vid));
        assert_eq!(route.ifindex, update.state.interfaces[&vid].index);
        assert!(routes.get_all_ipv4_lan_routes().await.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn routing_tracks_address_services_without_writing_implicit_configs() -> Result<()> {
    use landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let service = LanNetworkService::new(&db);
    let id = service.create(network(20)).await?.id;
    assert!(service.effective_routes().await?.is_empty());
    let dhcp = db.dhcp_v4_server_store();
    let ipv6 = db.lan_ipv6_v2_service_store();
    let legacy = db.route_lan_service_store();
    dhcp.checked_upsert(DHCPv4ServiceConfig::new(id)).await?;
    let automatic = service.effective_routes().await?;
    assert_eq!(automatic.len(), 1);
    assert!(automatic[0].enable && automatic[0].lan_network_id == id);
    assert!(legacy.list().await?.is_empty());
    ipv6.checked_upsert(serde_json::from_value(json!({
        "lan_network_id": id, "enable": true, "config": {
            "mode":"slaac", "dhcpv6":{"enable":false},
            "ra_flag":{"home_agent":false,"managed_address_config":false,"nd_proxy":false,
              "other_config":false,"prf":0,"reserved":0},
            "prefix_groups":[{"group_id":"lan-v6",
                "parent":{"t":"static","base_prefix":"fd00::","parent_prefix_len":60},
                "ra":{"pool_index":1}}]
        }
    }))?)
    .await?;
    assert_eq!(service.effective_routes().await?, automatic);
    dhcp.delete_and_get(id).await?;
    assert_eq!(service.effective_routes().await?, automatic);
    let disabled = legacy
        .checked_upsert(RouteLanServiceConfig { enable: false, ..automatic[0].clone() })
        .await?
        .new;
    assert_eq!(service.effective_routes().await?, vec![disabled]);
    legacy.delete_and_get(id).await?;
    assert_eq!(service.effective_routes().await?, automatic);
    ipv6.delete_and_get(id).await?;
    assert!(service.effective_routes().await?.is_empty());
    let explicit = legacy
        .checked_upsert(serde_json::from_value(json!({
            "lan_network_id":id, "enable":true,
            "static_routes":[{"next_hop":"192.168.1.2","subnet":"10.0.0.0","sub_prefix":8}]
        }))?)
        .await?
        .new;
    assert_eq!(service.effective_routes().await?, vec![explicit]);
    Ok(())
}
