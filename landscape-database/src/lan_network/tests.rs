use landscape_common::database::{ServiceConfigError, error::DbError, store::ConfigStore};
use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode};
use landscape_common::domain::init::InitConfig;
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError as Error,
};

use serde_json::json;

use crate::provider::LandscapeDBServiceProvider;

fn network(vid: u16) -> LanNetworkConfig {
    serde_json::from_value(
        json!({"mode":{"t":"vlan_filtering","vid":vid}, "name":format!("net{vid}")}),
    )
    .unwrap()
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
    config.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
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
async fn auto_init_dhcp_conflict_rolls_back_new_ports_and_restores_existing_config() {
    use landscape_common::domain::lan::dhcpv4::{DhcpConfigError, config::DHCPv4ServiceConfig};

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let lan = db.lan_network_store().insert(network(42)).await.unwrap().new;
    let dhcp = db.dhcp_v4_server_store();
    dhcp.insert(DHCPv4ServiceConfig::new(lan.id)).await.unwrap();
    let mut saved = port("eth0");
    saved.zone_type = IfaceZoneType::Undefined;
    let saved = db.iface_store().insert(saved).await.unwrap().new;

    // The existing DHCP pool conflicts only after both ports and memberships were written.
    let error =
        db.auto_init_ops().init_default_network(&[port("eth0"), port("eth1")]).await.unwrap_err();
    assert!(matches!(
        error,
        DbError::Validation(ServiceConfigError::Dhcp(DhcpConfigError::IpConflict {
            conflict_network_id, ..
        })) if conflict_network_id == lan.id
    ));

    let ports = db.iface_store().list().await.unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].name, saved.name);
    assert_eq!(ports[0].zone_type, saved.zone_type);
    assert_eq!(ports[0].update_at, saved.update_at);
    assert!(db.lan_network_member_store().list().await.unwrap().is_empty());
    let servers = dhcp.list().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].lan_network_id, lan.id);
    assert_eq!(db.lan_network_store().list().await.unwrap(), vec![lan]);
}

#[tokio::test]
async fn wire_vid_and_switch_vid_are_mutually_exclusive_in_both_directions() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let interfaces = db.iface_store();
    let networks = db.lan_network_store();
    let mut lan = networks.insert(network(20)).await.unwrap().new;
    let mut iface = vlan("custom", "p0", 20);
    iface.zone_type = IfaceZoneType::Undefined; // new VLAN devices start here
    vid_conflict(interfaces.insert(iface).await.unwrap_err(), 20);
    let mut old = interfaces.insert(vlan("other", "p1", 21)).await.unwrap().new;
    interfaces.insert(vlan("other2", "p2", 21)).await.unwrap();
    old.create_dev_type = CreateDevType::Vlan { parent_iface_name: "p1".into(), vlan_id: 20 };
    vid_conflict(interfaces.update(old).await.unwrap_err(), 20);
    vid_conflict(networks.insert(network(21)).await.unwrap_err(), 21);
    lan.mode = network(21).mode;
    vid_conflict(networks.update(lan.clone()).await.unwrap_err(), 21);
    assert_eq!(networks.find_by_id(lan.id).await.unwrap().unwrap().vid(), Some(20));
    vid_conflict(networks.insert_many(vec![network(8), network(20)]).await.unwrap_err(), 20);
    assert_eq!(networks.list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn active_lan_ports_can_host_standalone_vlans_with_distinct_vids() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let interfaces = db.iface_store();
    let networks = db.lan_network_store();
    let members = db.lan_network_member_store();
    let lan = networks.insert(network(10)).await.unwrap().new;
    interfaces.insert(port("p0")).await.unwrap();
    members.insert(member(&lan, "p0", false)).await.unwrap();
    interfaces.insert(vlan("wan0", "p0", 41)).await.unwrap();
    vid_conflict(interfaces.insert(vlan("bad", "p0", 10)).await.unwrap_err(), 10);
    vid_conflict(networks.insert(network(41)).await.unwrap_err(), 41);

    interfaces.insert(port("p1")).await.unwrap();
    interfaces.insert(vlan("guest", "p1", 42)).await.unwrap();
    let direct =
        serde_json::from_value(json!({"mode":{"t":"interface","iface_name":"p1"}})).unwrap();
    networks.insert(direct).await.unwrap();
    interfaces.insert(vlan("office", "p1", 43)).await.unwrap();
}

#[tokio::test]
async fn only_lan_interfaces_can_join_and_members_must_detach_before_leaving() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let interfaces = db.iface_store();
    let members = db.lan_network_member_store();
    let lan = db.lan_network_store().insert(network(42)).await.unwrap().new;
    let mut nic = port("p0");
    nic.zone_type = IfaceZoneType::Undefined;
    let mut nic = interfaces.insert(nic).await.unwrap().new;
    assert!(members.insert(member(&lan, "p0", true)).await.is_err());
    let direct =
        serde_json::from_value(json!({"mode":{"t":"interface","iface_name":"p0"}})).unwrap();
    assert!(db.lan_network_store().insert(direct).await.is_err());
    nic.zone_type = IfaceZoneType::Lan;
    let mut nic = interfaces.update(nic).await.unwrap().new;
    let binding = members.insert(member(&lan, "p0", true)).await.unwrap().new;
    nic.zone_type = IfaceZoneType::Undefined;
    assert!(interfaces.update(nic.clone()).await.is_err());
    nic.zone_type = IfaceZoneType::Wan;
    assert!(matches!(
        interfaces.update(nic).await,
        Err(DbError::Validation(ServiceConfigError::LanNetwork(Error::InvalidMember { .. })))
    ));
    let mut wan = port("wan0");
    wan.zone_type = IfaceZoneType::Wan;
    interfaces.insert(wan).await.unwrap();
    assert!(matches!(
        members.insert(member(&lan, "wan0", false)).await,
        Err(DbError::Validation(ServiceConfigError::LanNetwork(Error::InvalidMember { .. })))
    ));
    let saved = interfaces.find_by_id("p0".into()).await.unwrap().unwrap();
    assert_eq!(saved.zone_type, IfaceZoneType::Lan);
    assert_eq!(members.list().await.unwrap(), vec![binding]);
}

#[tokio::test]
async fn check_port_modes_in_both_directions_and_lock_both_member_keys() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let interfaces = db.iface_store();
    let networks = db.lan_network_store();
    let members = db.lan_network_member_store();
    let lan = networks.insert(network(1)).await.unwrap().new;
    let other = networks.insert(network(2)).await.unwrap().new;
    let mut ap = port("wlan0");
    ap.wifi_mode = WifiMode::AP;
    let mut eth = interfaces.insert(port("p0")).await.unwrap().new;
    interfaces
        .insert_many(vec![vlan("custom", "p0", 20), ap, NetworkIfaceConfig::crate_default_br_lan()])
        .await
        .unwrap();

    for name in ["custom", "wlan0"] {
        assert!(matches!(
            members.insert(member(&lan, name, true)).await,
            Err(DbError::Validation(ServiceConfigError::LanNetwork(Error::UntaggedOnly { .. })))
        ));
        members.insert(member(&lan, name, false)).await.unwrap();
    }
    assert!(members.insert(member(&lan, "br_lan", false)).await.is_err());
    assert!(members.insert(member(&network(8), "p0", false)).await.is_err());
    assert!(members.insert(member(&lan, "missing", false)).await.is_err());
    let tagged = members.insert(member(&lan, "p0", true)).await.unwrap().new;
    eth.wifi_mode = WifiMode::AP;
    assert!(interfaces.update(eth).await.is_err());
    let native = members.insert(member(&other, "p0", false)).await.unwrap().new;
    let mut update = tagged.clone();
    update.tagged = false;
    assert!(members.update(update.clone()).await.is_err());
    let ids = vec![(other.id, "p0".into()), (lan.id, "p0".into())];
    assert_eq!(members.find_ids(ids.clone()).await.unwrap(), vec![native, tagged]);
    members.delete_and_get(ids[0].clone()).await.unwrap();
    members.update(update.clone()).await.unwrap();
    assert!(matches!(members.update(update).await, Err(DbError::Conflict)));
    assert!(interfaces.delete_and_get("p0".into()).await.is_err());
    networks.delete_and_get(lan.id).await.unwrap();
    assert!(members.list().await.unwrap().is_empty());
    assert!(interfaces.find_by_id("p0".into()).await.unwrap().is_some());
}

#[tokio::test]
async fn importing_conflicting_vlan_or_tagged_subinterface_rolls_back_snapshot() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let initial = db.lan_network_store().insert(network(42)).await.unwrap().new;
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
    let dhcp = orphan(
        "lost0",
        "dhcp_v4",
        false,
        serde_json::to_string(&DHCPv4ServerConfig::default()).unwrap(),
    );
    let other = orphan("lost1", "dhcp_v4", true, dhcp.config.clone());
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
        orphan_lan_services: vec![other.clone(), dhcp.clone(), ipv6.clone()],
        ..Default::default()
    }))
    .await
    .unwrap();
    let networks = db.lan_network_store();
    assert!(db.lan_ipv6_v2_service_store().list().await.unwrap().is_empty());
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
    assert!(networks.assign_orphan(dhcp.id, crate::DBId::new_v4()).await.is_err());
    assert_eq!(networks.list_orphans().await.unwrap().len(), 3);
    networks.assign_orphan(dhcp.id, lan.id).await.unwrap();
    assert!(networks.assign_orphan(other.id, lan.id).await.is_err());
    assert!(!db.dhcp_v4_server_store().find_by_id(lan.id).await.unwrap().unwrap().enable);
    networks.assign_orphan(ipv6.id, lan.id).await.unwrap();
    assert!(db.lan_ipv6_v2_service_store().find_by_id(lan.id).await.unwrap().unwrap().enable);
    assert_eq!(networks.list_orphans().await.unwrap()[0].id, other.id);
    networks.delete_orphan(other.id).await.unwrap();
    assert!(networks.list_orphans().await.unwrap().is_empty());
    networks.delete_and_get(lan.id).await.unwrap();
    assert!(db.lan_ipv6_v2_service_store().list().await.unwrap().is_empty());
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn unbound_devices_are_excluded_from_each_lan_and_survive_lan_deletion() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let networks = db.lan_network_store();
    let lan = networks.insert(network(3)).await.unwrap().new;
    let other = networks.insert(network(4)).await.unwrap().new;
    db.dhcp_v4_server_store()
        .insert(landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig::new(lan.id))
        .await
        .unwrap();
    let devices = db.enrolled_device_store();
    for (id, suffix) in [(Some(lan.id), 2), (None, 3)] {
        devices
            .insert(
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
        Migrator, MigratorTrait,
        runner::{down_transactional, up_transactional},
    };
    use sea_orm::ConnectionTrait;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    // Seed the legacy schema even when newer, unrelated migrations exist.
    let migrations = Migrator::migrations();
    let start =
        migrations.iter().position(|m| m.name() == "m20261216_000000_lan_networks").unwrap();
    let steps = (migrations.len() - start) as u32;
    down_transactional::<Migrator, _>(&db.database, Some(steps)).await.unwrap();
    db.database.execute_unprepared(r#"
        INSERT INTO net_iface_configs(name,zone_type,create_dev_type) VALUES ('br-0123456789ab','lan','{"t":"bridge"}');
        INSERT INTO net_iface_configs(name,zone_type,create_dev_type,controller_name) VALUES ('p0','undefined','{"t":"no_need_to_create"}','br-0123456789ab');
        INSERT INTO dhcp_v4_server_configs (iface_name,enable,ip_range_start,server_ip_addr,network_mask,update_at,custom_options)
        VALUES ('missing',1,'10.0.1.12','10.0.1.1',24,123,'[]');
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db.database, None).await.unwrap();
    let networks = db.lan_network_store();
    let mut lan = networks.list().await.unwrap().pop().unwrap();
    lan.name = "renamed".into();
    networks.update(lan.clone()).await.unwrap();
    assert!(db.iface_store().find_by_id("br-0123456789ab".into()).await.unwrap().is_none());
    let port = db.iface_store().find_by_id("p0".into()).await.unwrap().unwrap();
    assert!(port.controller_name.is_none());
    assert_eq!(port.zone_type, IfaceZoneType::Lan);
    assert_eq!(networks.iface_for_network(lan.id).await.unwrap(), "br-0123456789ab");
    let pending = networks.list_orphans().await.unwrap();
    let id = pending[0].id;
    // Simulate a snapshot exported before membership required the LAN zone.
    let mut ifaces = db.iface_store().list().await.unwrap();
    ifaces.iter_mut().find(|i| i.name == "p0").unwrap().zone_type = IfaceZoneType::Undefined;
    let snapshot = InitConfig {
        lan_networks: networks.list().await.unwrap(),
        ifaces,
        lan_network_members: db.lan_network_member_store().list().await.unwrap(),
        orphan_lan_services: pending,
        ..Default::default()
    };
    db.truncate_and_fit_from(Some(snapshot)).await.unwrap();
    let restored = db.iface_store().find_by_id("p0".into()).await.unwrap().unwrap();
    assert_eq!(restored.zone_type, IfaceZoneType::Lan);
    assert_eq!(db.lan_network_member_store().members(lan.id).await.unwrap()[0].iface_name, "p0");
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
    networks.assign_orphan(id, lan.id).await.unwrap();
    let active = db.dhcp_v4_server_store().find_by_id(lan.id).await.unwrap().unwrap();
    assert!(active.enable);
    assert_eq!(active.config.ip_range_start.to_string(), "10.0.1.12");
    let deleted = networks.delete_network(lan.id).await.unwrap();
    assert_eq!(deleted.iface_name, "br-0123456789ab");
    assert_eq!(deleted.dhcp.unwrap().config.ip_range_start, active.config.ip_range_start);
    networks.ensure_iface_deletable("br-0123456789ab").await.unwrap();
}

#[tokio::test]
async fn replace_iface_memberships_moves_pvid_atomically_and_detects_stale_sets() {
    use std::collections::BTreeMap;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().insert(port("p0")).await.unwrap();
    let networks = db.lan_network_store();
    let a = networks.insert(network(10)).await.unwrap().new.id;
    let b = networks.insert(network(20)).await.unwrap().new.id;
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
        assert!(networks.pending_detaches().await.unwrap().is_empty());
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
    assert!(networks.pending_detaches().await.unwrap().is_empty());
    // The dedicated switch needs no pending work, even after its last VID is removed.
    let versions = result.iter().map(|m| (m.lan_network_id, m.update_at)).collect();
    ports.replace_iface_memberships("p0", &versions, &BTreeMap::new()).await.unwrap();
    assert!(networks.pending_detaches().await.unwrap().is_empty());
}

#[tokio::test]
async fn import_cannot_claim_switch_interfaces_on_error() {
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
    }
}

#[tokio::test]
async fn warm_upgrade_makes_legacy_bridge_members_editable_without_reimport() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("upgrade.sqlite");
    super::test_support::create_legacy_lan_db(&path).await.unwrap();
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let interfaces = db.iface_store();
    let members = db.lan_network_member_store();
    let mut port = interfaces.find_by_id("p0".into()).await.unwrap().unwrap();
    assert_eq!(port.zone_type, IfaceZoneType::Lan);
    assert!(port.controller_name.is_none());
    port.enable_in_boot = !port.enable_in_boot;
    let saved = interfaces.update(port.clone()).await.unwrap().new;
    assert_eq!(saved.enable_in_boot, port.enable_in_boot);

    let bridge = db
        .lan_network_store()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|lan| lan.iface_name() == "br_lan")
        .unwrap();
    let binding = members.find_by_id((bridge.id, port.name.clone())).await.unwrap().unwrap();
    let updated = members
        .save_member(bridge.id, port.name.clone(), false, Some(binding.update_at))
        .await
        .unwrap();
    members
        .replace_iface_memberships(
            &port.name,
            &[(bridge.id, updated.update_at)].into(),
            &Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        db.lan_network_store().pending_detaches().await.unwrap(),
        vec![("br_lan".into(), port.name.clone(), bridge.id)]
    );
    let restored = members
        .replace_iface_memberships(&port.name, &Default::default(), &[(bridge.id, false)].into())
        .await
        .unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].lan_network_id, bridge.id);
}

#[tokio::test]
async fn finishing_legacy_adoption_retains_original_membership_for_downgrade() {
    use migration::{Migrator, MigratorTrait, runner::down_transactional};
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("upgrade.sqlite");
    super::test_support::create_legacy_lan_db(&path).await.unwrap();
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let networks = db.lan_network_store();
    assert!(!networks.pending_legacy_bridges().await.unwrap().is_empty());
    networks.finish_legacy_adoption().await.unwrap();
    assert!(networks.pending_legacy_bridges().await.unwrap().is_empty());
    let migrations = Migrator::migrations();
    let start =
        migrations.iter().position(|m| m.name() == "m20261216_000000_lan_networks").unwrap();
    down_transactional::<Migrator, _>(&db.database, Some((migrations.len() - start) as u32))
        .await
        .unwrap();
    let row = db
        .database
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT controller_name, zone_type FROM net_iface_configs WHERE name = 'p0'",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get_by_index::<String>(0).unwrap(), "br_lan");
    assert_eq!(row.try_get_by_index::<String>(1).unwrap(), "undefined");
}

#[tokio::test]
async fn warm_upgrade_reads_gateways_with_null_legacy_mac_bindings() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("upgrade.sqlite");
    super::test_support::create_legacy_lan_db(&path).await.unwrap();
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    let networks = db.lan_network_store();
    let services = db.dhcp_v4_server_store().list().await.unwrap();
    assert_eq!(services.len(), 2);
    for service in services {
        let lan = networks.find_by_id(service.lan_network_id).await.unwrap().unwrap();
        assert_eq!(lan.iface_name(), lan.name);
        assert!(lan.enable_routing);
    }
    assert_eq!(db.dhcp_v4_server_store().list().await.unwrap().len(), 2);
}

#[tokio::test]
async fn tagged_limit_is_per_port_and_allows_swapping_a_full_ports_native_lan() {
    use std::collections::BTreeMap;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    db.iface_store().insert_many(vec![port("p0"), port("p1")]).await.unwrap();
    let lans: Vec<_> = (1..=10).map(network).collect();
    db.lan_network_store().insert_many(lans.clone()).await.unwrap();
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
    ports.update(first).await.unwrap();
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
    limit(ports.insert_many(vec![other.clone(), member(&lans[9], "p0", true)]).await.unwrap_err());
    assert!(ports.iface_memberships("p1").await.unwrap().is_empty());
    ports.insert(other).await.unwrap();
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
                .map(|lan| member(lan, "p0", overflow || lan.vid() != Some(9)))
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

#[tokio::test]
async fn release_vid_before_reuse_even_if_routing_is_off() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let repo = db.lan_network_store();
    let mut a = repo.insert(network(10)).await.unwrap().new;
    let mut b = repo.insert(network(20)).await.unwrap().new;
    let before = repo.topology().await.unwrap();
    a.mode = network(20).mode;
    vid_conflict(repo.update_network(a.clone()).await.unwrap_err(), 20);
    assert_eq!(repo.topology().await.unwrap(), before);
    a.mode = network(30).mode;
    let mut staged = repo.update_network(a.clone()).await.unwrap();
    assert!(matches!(repo.update_network(a).await, Err(DbError::Conflict)));
    b.mode = network(10).mode;
    repo.update_network(b).await.unwrap();
    staged.mode = network(20).mode;
    repo.update_network(staged).await.unwrap();
}

#[tokio::test]
async fn traditional_bridges_and_vlan_parents_are_exclusive_in_both_orders() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let networks = db.lan_network_store();
    let members = db.lan_network_member_store();
    let ifaces = db.iface_store();
    let bridge = networks
        .insert(
            serde_json::from_value(json!({
                "mode":{"t":"interface","iface_name":"office","create_bridge":true}
            }))
            .unwrap(),
        )
        .await
        .unwrap()
        .new;
    ifaces.insert(port("p0")).await.unwrap();
    members.save_member(bridge.id, "p0".into(), false, None).await.unwrap();
    let child = vlan("guest", "p0", 41);
    assert!(matches!(
        ifaces.insert(child.clone()).await,
        Err(DbError::Validation(ServiceConfigError::Iface(
            landscape_common::domain::iface::IfaceConfigError::VlanParentZone { .. }
        )))
    ));
    assert!(ifaces.ensure_vlan_parent("p0").await.is_err());
    assert!(ifaces.insert(vlan("nested", "office", 42)).await.is_err());
    members.delete_and_get((bridge.id, "p0".into())).await.unwrap();
    ifaces.insert(child.clone()).await.unwrap();
    assert!(members.save_member(bridge.id, "p0".into(), false, None).await.is_err());
    assert!(
        members
            .replace_iface_memberships("p0", &Default::default(), &[(bridge.id, false)].into())
            .await
            .is_err()
    );
    assert!(members.list().await.unwrap().is_empty());

    let mut switched = networks.insert(network(10)).await.unwrap().new;
    members.save_member(switched.id, "p0".into(), false, None).await.unwrap();
    switched.mode =
        serde_json::from_value(json!({"t":"interface","iface_name":"newbr","create_bridge":true}))
            .unwrap();
    assert!(networks.update_network(switched.clone()).await.is_err());

    let snapshot = InitConfig {
        ifaces: vec![child, port("p0")],
        lan_network_members: vec![member(&bridge, "p0", false)],
        lan_networks: vec![bridge],
        ..Default::default()
    };
    assert!(matches!(
        db.truncate_and_fit_from(Some(snapshot)).await,
        Err(DbError::Validation(ServiceConfigError::Iface(
            landscape_common::domain::iface::IfaceConfigError::HasVlanChildren { .. }
        )))
    ));
    assert_eq!(networks.find_by_id(switched.id).await.unwrap().unwrap().vid(), Some(10));
}

#[tokio::test]
async fn interface_bindings_and_bridge_members_are_exclusive() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let repo = db.lan_network_store();
    let members = db.lan_network_member_store();
    let interface = |name: &str, bridge: bool| {
        serde_json::from_value::<LanNetworkConfig>(
            json!({"mode":{"t":"interface","iface_name":name,"create_bridge":bridge}}),
        )
        .unwrap()
    };
    db.iface_store().insert(port("p0")).await.unwrap();
    let bridge = repo.insert(interface("br0", true)).await.unwrap().new;
    let direct = repo.insert(interface("docker0", false)).await.unwrap().new;
    let vlan = repo.insert(network(1)).await.unwrap().new;
    assert!(members.save_member(direct.id, "p0".into(), false, None).await.is_err());
    assert!(members.save_member(bridge.id, "p0".into(), true, None).await.is_err());
    members.save_member(bridge.id, "p0".into(), false, None).await.unwrap();
    assert!(members.save_member(vlan.id, "p0".into(), true, None).await.is_err());
    assert!(repo.insert(interface("p0", false)).await.is_err());
    repo.delete_network(bridge.id).await.unwrap();
    let nic = repo.insert(interface("p0", false)).await.unwrap().new;
    assert!(repo.ensure_iface_deletable("p0").await.is_err());
    assert!(members.save_member(vlan.id, "p0".into(), true, None).await.is_err());
    assert_eq!(repo.iface_for_network(nic.id).await.unwrap(), "p0");
}

#[tokio::test]
async fn static_routes_have_independent_ids_and_survive_unbinding() {
    use landscape_common::domain::lan::route::StaticRouteConfig;
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let repo = db.lan_network_store();
    let lan = repo.insert(network(15)).await.unwrap().new;
    let routes = db.static_route_store();
    for subnet in ["10.0.0.0", "10.1.0.0"] {
        let route:StaticRouteConfig=serde_json::from_value(json!({
            "lan_network_id":lan.id,"enable":true,"subnet":subnet,"next_hop":"192.168.1.1","sub_prefix":16
        })).unwrap();
        routes.insert(route).await.unwrap();
    }
    repo.delete_network(lan.id).await.unwrap();
    let saved = routes.list().await.unwrap();
    assert_eq!(saved.len(), 2);
    assert!(saved.iter().all(|r| r.lan_network_id.is_none()));
    assert_ne!(saved[0].id, saved[1].id);
    let mut stale = saved[0].clone();
    stale.lan_network_id = Some(lan.id);
    assert!(routes.update(stale).await.is_err());
}
