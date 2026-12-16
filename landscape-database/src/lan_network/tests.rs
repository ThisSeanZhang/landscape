use landscape_common::database::{ServiceConfigError, error::DbError, store::ConfigStore};
use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode};
use landscape_common::domain::init::InitConfig;
use landscape_common::domain::lan::network::{
    LanNetworkConfig, LanNetworkMemberConfig, error::LanNetworkConfigError as Error,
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
    down_transactional::<Migrator, _>(&db.database, Some(2)).await.unwrap();
    db.database.execute_unprepared(r#"
        INSERT INTO net_iface_configs(name,zone_type,create_dev_type) VALUES ('office','lan','{"t":"bridge"}');
        INSERT INTO dhcp_v4_server_configs (iface_name,enable,ip_range_start,server_ip_addr,network_mask,update_at,custom_options)
        VALUES ('missing',1,'10.0.1.12','10.0.1.1',24,123,'[]');
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db.database, Some(2)).await.unwrap();
    let networks = db.lan_network_store();
    let mut lan = networks.list().await.unwrap().pop().unwrap();
    lan.name = "renamed".into();
    networks.checked_upsert(lan.clone()).await.unwrap();
    assert!(networks.ensure_iface_deletable("office").await.is_err());
    assert_eq!(networks.iface_for_network(lan.id).await.unwrap(), "office");
    let pending = networks.list_orphans().await.unwrap();
    let id = pending[0].id;
    let snapshot = InitConfig {
        lan_networks: networks.list().await.unwrap(),
        ifaces: db.iface_store().list().await.unwrap(),
        lan_legacy_interfaces: networks.legacy_interfaces().await.unwrap(),
        orphan_lan_services: pending,
        ..Default::default()
    };
    db.truncate_and_fit_from(Some(snapshot)).await.unwrap();
    assert_eq!(networks.network_for_iface("office").await.unwrap(), Some(lan.id));
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
    networks.assign_orphan(id, lan.id).await.unwrap();
    let active = db.dhcp_v4_server_store().find_by_id(lan.id).await.unwrap().unwrap();
    assert!(active.enable);
    assert_eq!(active.config.ip_range_start.to_string(), "10.0.1.12");
    let deleted = networks.delete_network(lan.id).await.unwrap();
    assert_eq!(deleted.iface_name, "office");
    assert_eq!(deleted.dhcp.unwrap().config.ip_range_start, active.config.ip_range_start);
    networks.ensure_iface_deletable("office").await.unwrap();
}
