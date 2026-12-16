use landscape_common::database::{ServiceConfigError, error::DbError, store::ConfigStore};
use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode};
use landscape_common::domain::init::InitConfig;
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError as Error,
};
use landscape_common::domain::lan::{
    dhcpv4::config::DHCPv4ServiceConfig,
    network::{LanTopologySnapshot, ReplaceLanTopology},
};
use serde_json::json;

use crate::provider::LandscapeDBServiceProvider;

fn network(vid: u16) -> LanNetworkConfig {
    serde_json::from_value(json!({"vid":vid, "name":format!("net{vid}")})).unwrap()
}

fn member(lan: &LanNetworkConfig, name: &str, tagged: bool) -> LanNetworkMemberConfig {
    LanNetworkMemberConfig {
        lan_network_id: lan.id,
        iface_name: name.to_owned(),
        tagged,
        update_at: 0.0,
    }
}

fn vlan(name: &str, parent: &str, vid: u16) -> NetworkIfaceConfig {
    NetworkIfaceConfig::create_vlan(name.into(), parent.into(), vid, Some(IfaceZoneType::Lan))
}

fn port(name: &str) -> NetworkIfaceConfig {
    let mut config = NetworkIfaceConfig::crate_bridge(name.into(), Some(IfaceZoneType::Lan));
    config.create_dev_type = CreateDevType::NoNeedToCreate;
    config
}

fn vid_conflict(err: DbError, expected: u16) {
    assert!(
        matches!(&err, DbError::Validation(ServiceConfigError::LanNetwork(
        Error::VidInUse { vid, .. })) if *vid == expected),
        "{err:?}"
    );
}

#[tokio::test]
async fn wire_vid_and_switch_vid_are_mutually_exclusive_in_both_directions() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let interfaces = db.iface_store();
    let networks = db.lan_network_store();
    let mut lan = networks.checked_upsert(network(20)).await.unwrap().new;
    let mut iface = vlan("custom", "p0", 20);
    iface.zone_type = IfaceZoneType::Undefined; // new VLAN devices start here
    vid_conflict(interfaces.checked_upsert(iface).await.unwrap_err(), 20);
    let mut old = interfaces.checked_upsert(vlan("other", "p1", 21)).await.unwrap().new;
    interfaces.checked_upsert(vlan("other2", "p2", 21)).await.unwrap();
    old.create_dev_type = CreateDevType::Vlan { parent_iface_name: "p1".into(), vlan_id: 20 };
    vid_conflict(interfaces.checked_upsert(old).await.unwrap_err(), 20);
    vid_conflict(networks.checked_upsert(network(21)).await.unwrap_err(), 21);
    lan.vid = 21;
    vid_conflict(networks.checked_upsert(lan.clone()).await.unwrap_err(), 21);
    assert_eq!(networks.find_by_id(lan.id).await.unwrap().unwrap().vid, 20);
    vid_conflict(
        networks.checked_upsert_many(vec![network(8), network(20)]).await.unwrap_err(),
        20,
    );
    assert_eq!(networks.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn check_port_modes_in_both_directions_and_lock_both_member_keys() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let interfaces = db.iface_store();
    let networks = db.lan_network_store();
    let members = db.lan_network_member_store();
    let lan = networks.checked_upsert(network(1)).await.unwrap().new;
    let other = networks.checked_upsert(network(2)).await.unwrap().new;
    let mut ap = port("wlan0");
    ap.wifi_mode = WifiMode::AP;
    let mut eth = interfaces.checked_upsert(port("p0")).await.unwrap().new;
    interfaces
        .checked_upsert_many(vec![
            vlan("custom", "p0", 20),
            ap,
            NetworkIfaceConfig::crate_default_br_lan(),
        ])
        .await
        .unwrap();

    for name in ["custom", "wlan0"] {
        assert!(matches!(
            members.checked_upsert(member(&lan, name, true)).await,
            Err(DbError::Validation(ServiceConfigError::LanNetwork(Error::UntaggedOnly { .. })))
        ));
        members.checked_upsert(member(&lan, name, false)).await.unwrap();
    }
    assert!(members.checked_upsert(member(&lan, "br_lan", false)).await.is_err());
    assert!(members.checked_upsert(member(&network(8), "p0", false)).await.is_err());
    assert!(members.checked_upsert(member(&lan, "missing", false)).await.is_err());
    let tagged = members.checked_upsert(member(&lan, "p0", true)).await.unwrap().new;
    eth.wifi_mode = WifiMode::AP;
    assert!(interfaces.checked_upsert(eth).await.is_err());
    let native = members.checked_upsert(member(&other, "p0", false)).await.unwrap().new;
    let mut update = tagged.clone();
    update.tagged = false;
    assert!(members.checked_upsert(update.clone()).await.is_err());
    let ids = vec![(other.id, "p0".into()), (lan.id, "p0".into())];
    assert_eq!(members.find_ids(ids.clone()).await.unwrap(), vec![native, tagged]);
    members.delete_and_get(ids[0].clone()).await.unwrap();
    members.checked_upsert(update.clone()).await.unwrap();
    assert!(matches!(members.checked_upsert(update).await, Err(DbError::Conflict)));
    assert!(interfaces.delete_and_get("p0".into()).await.is_err());
    networks.delete_and_get(lan.id).await.unwrap();
    assert!(members.list().await.unwrap().is_empty());
    assert!(interfaces.find_by_id("p0".into()).await.unwrap().is_some());
}

#[tokio::test]
async fn importing_conflicting_vlan_or_tagged_subinterface_rolls_back_snapshot() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let initial = db.lan_network_store().checked_upsert(network(42)).await.unwrap().new;
    let lan = network(1);
    for (vid, tagged) in [(1, false), (20, true)] {
        let cfg = InitConfig {
            ifaces: vec![vlan("custom", "p0", vid)],
            lan_networks: vec![lan.clone()],
            lan_network_members: vec![member(&lan, "custom", tagged)],
            ..Default::default()
        };
        assert!(matches!(db.truncate_and_fit_from(Some(cfg)).await, Err(DbError::Validation(_))));
        assert_eq!(db.lan_network_store().list().await.unwrap(), vec![initial.clone()]);
    }
}

#[tokio::test]
async fn orphan_services_are_inactive_until_assigned_and_never_replace_existing_services() {
    use landscape_common::domain::lan::{
        dhcpv4::config::DHCPv4ServerConfig, network::OrphanLanService,
    };
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let lan = network(8);
    let orphan = |name: &str, kind: &str, enable: bool, config: String| OrphanLanService {
        id: crate::DBId::new_v4(),
        kind: kind.into(),
        iface_name: name.into(),
        enable,
        config,
        update_at: 123.0,
    };
    let route = orphan("lost0", "route", true, "null".into());
    let other = orphan("lost1", "route", false, "null".into());
    let dhcp = orphan(
        "lost0",
        "dhcp_v4",
        false,
        serde_json::to_string(&DHCPv4ServerConfig::default()).unwrap(),
    );
    let ipv6 = orphan(
        "lost0",
        "ipv6",
        true,
        json!({
            "ad_interval": 300, "lifetime": 300, "mode": "slaac", "dhcpv6": {"enable":false},
            "prefix_groups": [{"group_id": "lan-v6",
                "parent": {"t":"static","base_prefix":"fd00::","parent_prefix_len":60},
                "ra": {"pool_index": 1, "preferred_lifetime": 300, "valid_lifetime": 600}}],
            "ra_flag": {"home_agent":false,"managed_address_config":false,"nd_proxy":false,
              "other_config":false,"prf":0,"reserved":0}
        })
        .to_string(),
    );
    db.truncate_and_fit_from(Some(InitConfig {
        lan_networks: vec![lan.clone()],
        orphan_lan_services: vec![route.clone(), other.clone(), dhcp.clone(), ipv6.clone()],
        ..Default::default()
    }))
    .await
    .unwrap();
    let networks = db.lan_network_store();
    let routes = db.route_lan_service_store();
    assert!(routes.list().await.unwrap().is_empty());
    assert!(db.lan_ipv6_v2_service_store().list().await.unwrap().is_empty());
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
    assert!(networks.assign_orphan(route.id, crate::DBId::new_v4()).await.is_err());
    assert_eq!(networks.list_orphans().await.unwrap().len(), 4);
    networks.assign_orphan(route.id, lan.id).await.unwrap();
    assert!(networks.assign_orphan(other.id, lan.id).await.is_err());
    assert!(routes.find_by_id(lan.id).await.unwrap().unwrap().enable);
    networks.assign_orphan(dhcp.id, lan.id).await.unwrap();
    assert!(!db.dhcp_v4_server_store().find_by_id(lan.id).await.unwrap().unwrap().enable);
    networks.assign_orphan(ipv6.id, lan.id).await.unwrap();
    assert!(db.lan_ipv6_v2_service_store().find_by_id(lan.id).await.unwrap().unwrap().enable);
    assert_eq!(networks.list_orphans().await.unwrap()[0].id, other.id);
    networks.delete_orphan(other.id).await.unwrap();
    assert!(networks.list_orphans().await.unwrap().is_empty());
    networks.delete_and_get(lan.id).await.unwrap();
    assert!(routes.list().await.unwrap().is_empty());
    assert!(db.lan_ipv6_v2_service_store().list().await.unwrap().is_empty());
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn unbound_devices_are_excluded_from_each_lan_and_survive_lan_deletion() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let networks = db.lan_network_store();
    let lan = networks.checked_upsert(network(3)).await.unwrap().new;
    let other = networks.checked_upsert(network(4)).await.unwrap().new;
    db.dhcp_v4_server_store()
        .checked_upsert(landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig::new(
            lan.id,
        ))
        .await
        .unwrap();
    let devices = db.enrolled_device_store();
    for (id, suffix) in [(Some(lan.id), 2), (None, 3)] {
        devices
            .checked_upsert(
                serde_json::from_value(json!({
                    "mac":format!("02:00:00:00:00:0{suffix}"), "name":format!("dev{suffix}"),
                    "ipv4": format!("192.168.5.{suffix}"), "lan_network_id":id
                }))
                .unwrap(),
            )
            .await
            .unwrap();
    }
    for (id, count) in [(lan.id, 1), (other.id, 0)] {
        assert_eq!(devices.find_ipv6_bindings(id).await.unwrap().len(), count);
        assert_eq!(
            devices.find_dhcp_bindings(id, "192.168.5.1".parse().unwrap(), 24).await.unwrap().len(),
            count
        );
    }
    let bound = devices.find_ipv6_bindings(lan.id).await.unwrap().pop().unwrap();
    let deleted = networks.delete_network(lan.id).await.unwrap();
    let saved = devices.find_by_id(bound.id).await.unwrap().unwrap();
    assert_eq!(deleted.devices.len(), 1);
    assert_eq!(deleted.devices[0].old.as_ref().unwrap().id, bound.id);
    assert_eq!(deleted.devices[0].old.as_ref().unwrap().lan_network_id, Some(lan.id));
    assert_eq!(deleted.devices[0].new.lan_network_id, None);
    assert_eq!(deleted.devices[0].new.update_at, saved.update_at);
    assert_eq!(saved.lan_network_id, None);
    assert_eq!(saved.ipv4, bound.ipv4);
    assert!(saved.update_at > bound.update_at);
    assert_eq!(devices.list().await.unwrap().len(), 2);
    assert!(devices.find_ipv6_bindings(lan.id).await.unwrap().is_empty());
}

#[tokio::test]
async fn migrated_orphan_can_be_assigned_after_rename_and_snapshot_restore() {
    use migration::{
        Migrator,
        runner::{down_transactional, up_transactional},
    };
    use sea_orm::ConnectionTrait;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    down_transactional::<Migrator, _>(&db.database, Some(3)).await.unwrap();
    db.database.execute_unprepared(r#"
        INSERT INTO net_iface_configs(name,zone_type,create_dev_type) VALUES ('office','lan','{"t":"bridge"}');
        INSERT INTO net_iface_configs(name,zone_type,create_dev_type,controller_name) VALUES ('p0','undefined','{"t":"no_need_to_create"}','office');
        INSERT INTO dhcp_v4_server_configs (iface_name,enable,ip_range_start,server_ip_addr,network_mask,update_at,custom_options)
        VALUES ('missing',1,'10.0.1.12','10.0.1.1',24,123,'[]');
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db.database, Some(3)).await.unwrap();
    let networks = db.lan_network_store();
    let mut lan = networks.list().await.unwrap().pop().unwrap();
    lan.name = "renamed".into();
    networks.checked_upsert(lan.clone()).await.unwrap();
    assert!(db.iface_store().find_by_id("office".into()).await.unwrap().is_none());
    let port = db.iface_store().find_by_id("p0".into()).await.unwrap().unwrap();
    assert!(port.controller_name.is_none());
    assert_eq!(port.zone_type, IfaceZoneType::Lan);
    assert_eq!(networks.iface_for_network(lan.id).await.unwrap(), format!("ld_sw.{}", lan.vid));
    let upgrade = networks.pending_handover().await.unwrap().unwrap();
    assert!(upgrade.bridges["office"].contains("p0"));
    assert!(!upgrade.bridges.contains_key("renamed"));
    let pending = networks.list_orphans().await.unwrap();
    let id = pending[0].id;
    let snapshot = InitConfig {
        lan_networks: networks.list().await.unwrap(),
        ifaces: db.iface_store().list().await.unwrap(),
        lan_network_members: db.lan_network_member_store().list().await.unwrap(),
        orphan_lan_services: pending,
        ..Default::default()
    };
    db.truncate_and_fit_from(Some(snapshot)).await.unwrap();
    assert!(networks.pending_handover().await.unwrap().is_none());
    assert_eq!(db.lan_network_member_store().members(lan.id).await.unwrap()[0].iface_name, "p0");
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
    networks.assign_orphan(id, lan.id).await.unwrap();
    let active = db.dhcp_v4_server_store().find_by_id(lan.id).await.unwrap().unwrap();
    assert!(active.enable);
    assert_eq!(active.config.ip_range_start.to_string(), "10.0.1.12");
    let deleted = networks.delete_network(lan.id).await.unwrap();
    assert_eq!(deleted.iface_name, format!("ld_sw.{}", lan.vid));
    assert_eq!(deleted.dhcp.unwrap().config.ip_range_start, active.config.ip_range_start);
    networks.ensure_iface_deletable("office").await.unwrap();
}

#[tokio::test]
async fn replace_iface_memberships_moves_pvid_atomically_and_detects_stale_sets() {
    use std::collections::BTreeMap;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().checked_upsert(port("p0")).await.unwrap();
    let networks = db.lan_network_store();
    let a = networks.checked_upsert(network(10)).await.unwrap().new.id;
    let b = networks.checked_upsert(network(20)).await.unwrap().new.id;
    let ports = db.lan_network_member_store();
    let before = ports
        .replace_iface_memberships("p0", &BTreeMap::new(), &BTreeMap::from([(a, false), (b, true)]))
        .await
        .unwrap();
    let versions = before.iter().map(|m| (m.lan_network_id, m.update_at)).collect();
    for invalid in
        [BTreeMap::from([(a, false), (b, false)]), BTreeMap::from([(crate::DBId::new_v4(), false)])]
    {
        assert!(ports.replace_iface_memberships("p0", &versions, &invalid).await.is_err());
        assert_eq!(ports.iface_memberships("p0").await.unwrap(), before);
    }
    let result = ports
        .replace_iface_memberships("p0", &versions, &BTreeMap::from([(a, true), (b, false)]))
        .await
        .unwrap();
    assert!(result.iter().all(|m| m.tagged == (m.lan_network_id == a)));
    assert!(matches!(
        ports.replace_iface_memberships("p0", &versions, &BTreeMap::new()).await,
        Err(DbError::Conflict)
    ));
    assert_eq!(ports.iface_memberships("p0").await.unwrap(), result);
}

#[tokio::test]
async fn import_cannot_claim_switch_interfaces_or_erase_pending_handover_on_error() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("upgrade.sqlite");
    super::test_support::create_legacy_lan_db(&path).await.unwrap();
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let networks = db.lan_network_store();
    let original = networks.list().await.unwrap();
    let mut attached = port("p0");
    attached.controller_name = Some("ld_sw".into());
    for iface in [
        NetworkIfaceConfig::crate_bridge("ld_sw".into(), None),
        port("ld_sw.1"),
        attached,
        vlan("custom", "ld_sw", 42),
        vlan("custom", "ld_sw.1", 42),
    ] {
        let config = InitConfig { ifaces: vec![iface], ..Default::default() };
        assert!(matches!(
            db.truncate_and_fit_from(Some(config)).await,
            Err(DbError::Validation(_))
        ));
        assert_eq!(networks.list().await.unwrap(), original);
        assert!(networks.pending_handover().await.unwrap().unwrap().bridges.contains_key("br_lan"));
    }
}

#[tokio::test]
async fn warm_upgrade_reads_gateways_with_null_legacy_mac_bindings() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("upgrade.sqlite");
    super::test_support::create_legacy_lan_db(&path).await.unwrap();
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let networks = db.lan_network_store();
    let handover = networks.pending_handover().await.unwrap().unwrap();
    assert_eq!(handover.bridges["br_lan"], ["p0".to_owned(), "p1".to_owned()].into());
    assert!(handover.bridges["cold"].is_empty());
    assert!(!handover.bridges.contains_key("p2"));
    assert_eq!(handover.gateways.len(), 2);
    let services = db.dhcp_v4_server_store().list().await.unwrap();
    assert_eq!(services.len(), 2);
    for service in services {
        let lan = networks.find_by_id(service.lan_network_id).await.unwrap().unwrap();
        assert_eq!(handover.gateways[&lan.name], (lan.vid, service.config.server_ip_addr, 24));
    }
    networks.complete_handover().await.unwrap();
    assert!(networks.pending_handover().await.unwrap().is_none());
    assert_eq!(db.dhcp_v4_server_store().list().await.unwrap().len(), 2);
}

#[tokio::test]
async fn tagged_limit_is_per_port_and_allows_swapping_a_full_ports_native_lan() {
    use std::collections::BTreeMap;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().checked_upsert_many(vec![port("p0"), port("p1")]).await.unwrap();
    let lans: Vec<_> = (1..=10).map(network).collect();
    db.lan_network_store().checked_upsert_many(lans.clone()).await.unwrap();
    let ports = db.lan_network_member_store();
    let limit = |err: DbError| {
        assert!(
            matches!(&err, DbError::Validation(ServiceConfigError::LanNetwork(
            Error::TooManyTagged { iface_name, max: 8 }
        )) if iface_name == "p0"),
            "{err:?}"
        );
    };
    for lan in &lans[..8] {
        ports.save_member(lan.id, "p0".into(), true, None).await.unwrap();
    }
    let native = ports.save_member(lans[8].id, "p0".into(), false, None).await.unwrap();
    limit(ports.save_member(lans[9].id, "p0".into(), true, None).await.unwrap_err());
    limit(
        ports
            .save_member(native.lan_network_id, "p0".into(), true, Some(native.update_at))
            .await
            .unwrap_err(),
    );
    // Updating an existing tag doesn't consume an additional slot.
    let first = ports.find_by_id((lans[0].id, "p0".to_owned())).await.unwrap().unwrap();
    ports.checked_upsert(first).await.unwrap();
    let before = ports.iface_memberships("p0").await.unwrap();
    let versions = before.iter().map(|m| (m.lan_network_id, m.update_at)).collect();
    let mut modes: BTreeMap<_, _> = before.iter().map(|m| (m.lan_network_id, true)).collect();
    limit(ports.replace_iface_memberships("p0", &versions, &modes).await.unwrap_err());
    assert_eq!(ports.iface_memberships("p0").await.unwrap(), before);
    modes.insert(lans[0].id, false);
    let swapped = ports.replace_iface_memberships("p0", &versions, &modes).await.unwrap();
    assert_eq!(swapped.len(), 9);
    assert!(swapped.iter().all(|m| modes[&m.lan_network_id] == m.tagged));

    // An overflow must roll back earlier writes on a different port too.
    let other = member(&lans[9], "p1", true);
    limit(
        ports
            .checked_upsert_many(vec![other.clone(), member(&lans[9], "p0", true)])
            .await
            .unwrap_err(),
    );
    assert!(ports.iface_memberships("p1").await.unwrap().is_empty());
    ports.checked_upsert(other).await.unwrap();
}

#[tokio::test]
async fn import_rejects_a_ninth_tag_without_replacing_the_previous_snapshot() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let lans: Vec<_> = (1..=9).map(network).collect();
    for overflow in [false, true] {
        let cfg = InitConfig {
            ifaces: vec![port("p0")],
            lan_networks: lans.clone(),
            lan_network_members: lans
                .iter()
                .map(|lan| member(lan, "p0", overflow || lan.vid != 9))
                .collect(),
            ..Default::default()
        };
        let result = db.truncate_and_fit_from(Some(cfg)).await;
        if overflow {
            assert!(matches!(
                result,
                Err(DbError::Validation(ServiceConfigError::LanNetwork(Error::TooManyTagged {
                    max: 8,
                    ..
                })))
            ));
        } else {
            result.unwrap();
        }
        let rows = db.lan_network_member_store().iface_memberships("p0").await.unwrap();
        assert_eq!(rows.len(), 9);
        assert_eq!(rows.iter().filter(|m| m.tagged).count(), 8);
    }
}

fn edit(snapshot: &LanTopologySnapshot) -> ReplaceLanTopology {
    ReplaceLanTopology {
        revision: snapshot.revision.clone(),
        topology: snapshot.topology.clone(),
        delete_ids: vec![],
    }
}

#[tokio::test]
async fn topology_swaps_vids_and_native_ports_without_rebinding_services() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().checked_upsert(port("p0")).await.unwrap();
    let repo = db.lan_network_store();
    let empty = repo.topology_snapshot().await.unwrap();
    let mut create = edit(&empty);
    let (a, b, c) = (network(10), network(20), network(30));
    create.topology.members = vec![member(&a, "p0", false), member(&b, "p0", true)];
    create.topology.networks = vec![c, b.clone(), a.clone()];
    repo.validate_replacement(&create).await.unwrap();
    assert_eq!(repo.topology_snapshot().await.unwrap(), empty);
    let (saved, deleted) = repo.replace_topology(&create).await.unwrap();
    assert!(deleted.is_empty());
    assert_eq!(saved.topology.networks[0].id, a.id);
    let dhcp = db.dhcp_v4_server_store();
    let service = dhcp.checked_upsert(DHCPv4ServiceConfig::new(a.id)).await.unwrap().new;
    let mut swap = edit(&saved);
    swap.topology.networks[0].vid = 20;
    swap.topology.networks[1].vid = 10;
    for m in &mut swap.topology.members {
        m.tagged = !m.tagged;
        m.update_at = f64::MAX;
    }
    repo.validate_replacement(&swap).await.unwrap();
    assert_eq!(repo.topology_snapshot().await.unwrap(), saved);
    let (after, deleted) = repo.replace_topology(&swap).await.unwrap();
    assert!(deleted.is_empty());
    assert_eq!(after, repo.topology_snapshot().await.unwrap());
    assert_eq!(after.topology.networks[2], saved.topology.networks[2]);
    assert_eq!(repo.iface_for_network(a.id).await.unwrap(), "ld_sw.20");
    assert_eq!(repo.iface_for_network(b.id).await.unwrap(), "ld_sw.10");
    assert_eq!(dhcp.find_by_id(a.id).await.unwrap().unwrap().update_at, service.update_at);
    for (old, new) in saved.topology.members.iter().zip(&after.topology.members) {
        assert_eq!(new.tagged, new.lan_network_id == a.id);
        assert!(new.update_at > old.update_at && new.update_at < f64::MAX);
    }
    assert!(matches!(repo.replace_topology(&swap).await, Err(DbError::Conflict)));
    let mut noop = edit(&after);
    noop.topology.networks.reverse();
    noop.topology.members.reverse();
    assert_eq!(repo.replace_topology(&noop).await.unwrap().0, after);
}

#[tokio::test]
async fn topology_rejects_stale_additions_and_requires_explicit_removals() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().checked_upsert(port("p0")).await.unwrap();
    let repo = db.lan_network_store();
    let lan = repo.checked_upsert(network(10)).await.unwrap().new;
    let dhcp = db.dhcp_v4_server_store();
    dhcp.checked_upsert(DHCPv4ServiceConfig::new(lan.id)).await.unwrap();
    let stale = edit(&repo.topology_snapshot().await.unwrap());
    db.lan_network_member_store().save_member(lan.id, "p0".into(), false, None).await.unwrap();
    assert!(matches!(repo.validate_replacement(&stale).await, Err(DbError::Conflict)));
    assert!(matches!(repo.replace_topology(&stale).await, Err(DbError::Conflict)));
    let saved = repo.topology_snapshot().await.unwrap();
    let mut clear = edit(&saved);
    clear.topology.networks.clear();
    clear.topology.members.clear();
    for ids in [vec![], vec![lan.id, lan.id], vec![network(20).id]] {
        clear.delete_ids = ids;
        assert!(matches!(
            repo.replace_topology(&clear).await,
            Err(DbError::Validation(ServiceConfigError::LanNetwork(Error::DeleteMismatch)))
        ));
    }
    assert_eq!(repo.topology_snapshot().await.unwrap(), saved);
    clear.delete_ids = vec![lan.id];
    repo.validate_replacement(&clear).await.unwrap();
    assert!(dhcp.find_by_id(lan.id).await.unwrap().is_some());
    let (empty, deleted) = repo.replace_topology(&clear).await.unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].iface_name, "ld_sw.10");
    assert!(deleted[0].dhcp.is_some());
    assert!(empty.topology.networks.is_empty() && empty.topology.members.is_empty());
    assert!(dhcp.find_by_id(lan.id).await.unwrap().is_none());
}

#[tokio::test]
async fn invalid_final_topologies_preserve_the_entire_snapshot() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().checked_upsert_many(vec![port("p0"), vlan("p0.99", "p0", 99)]).await.unwrap();
    let repo = db.lan_network_store();
    let a = repo.checked_upsert(network(10)).await.unwrap().new;
    let b = network(20);
    let snapshot = repo.topology_snapshot().await.unwrap();
    for (added, members) in [
        (a.clone(), vec![]),
        (network(10), vec![]),
        (network(99), vec![]),
        (b.clone(), vec![member(&a, "p0", true), member(&a, "p0", false)]),
        (b.clone(), vec![member(&a, "p0", false), member(&b, "p0", false)]),
        (b.clone(), vec![member(&b, "p0.99", true)]),
        (b.clone(), vec![member(&network(40), "p0", true)]),
        (b.clone(), vec![member(&b, "missing", false)]),
    ] {
        let mut body = edit(&snapshot);
        body.topology.networks.push(added);
        body.topology.members = members;
        assert!(matches!(repo.validate_replacement(&body).await, Err(DbError::Validation(_))));
        assert!(matches!(repo.replace_topology(&body).await, Err(DbError::Validation(_))));
        assert_eq!(repo.topology_snapshot().await.unwrap(), snapshot);
    }
}

#[tokio::test]
async fn failure_after_cascade_rolls_back_services_and_memberships() {
    use sea_orm::{ConnectionTrait, sea_query::Index};

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().checked_upsert(port("p0")).await.unwrap();
    let repo = db.lan_network_store();
    let lan = repo.checked_upsert(network(10)).await.unwrap().new;
    db.lan_network_member_store().save_member(lan.id, "p0".into(), false, None).await.unwrap();
    let dhcp = db.dhcp_v4_server_store();
    let service = dhcp.checked_upsert(DHCPv4ServiceConfig::new(lan.id)).await.unwrap().new;
    let saved = repo.topology_snapshot().await.unwrap();

    // Inject a storage failure on the last insert, after the old LAN was removed.
    // Display names are normally allowed to repeat.
    let index = Index::create()
        .name("test_unique_lan_name")
        .table(super::entity::Entity)
        .col(super::entity::Column::Name)
        .unique()
        .to_owned();
    db.database.execute(db.database.get_database_backend().build(&index)).await.unwrap();
    let mut body = edit(&saved);
    body.delete_ids = vec![lan.id];
    body.topology.members.clear();
    body.topology.networks =
        vec![network(20), LanNetworkConfig { name: "net20".into(), ..network(30) }];
    repo.validate_replacement(&body).await.unwrap();
    assert!(matches!(repo.replace_topology(&body).await, Err(DbError::Database(_))));
    assert_eq!(repo.topology_snapshot().await.unwrap(), saved);
    assert_eq!(dhcp.find_by_id(lan.id).await.unwrap().unwrap().update_at, service.update_at);
}
