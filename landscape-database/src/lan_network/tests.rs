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
    assert!(networks.delete_and_get(lan.id).await.is_err());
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
