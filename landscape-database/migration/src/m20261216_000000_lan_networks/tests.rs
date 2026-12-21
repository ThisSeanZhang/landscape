use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement},
};

use super::Migration;
use crate::{
    Migrator,
    runner::{down_transactional, up_transactional},
};

/// Use the actual pre-migration schema, including defaults and indexes.
async fn legacy_db() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    let steps = Migrator::migrations().iter().position(|m| m.name() == Migration.name()).unwrap();
    up_transactional::<Migrator, _>(&db, Some(steps as u32)).await.unwrap();
    db
}

async fn scalar(db: &DatabaseConnection, sql: &str) -> i64 {
    let stmt = Statement::from_string(db.get_database_backend(), sql);
    db.query_one(stmt).await.unwrap().unwrap().try_get_by_index(0).unwrap()
}

#[tokio::test]
async fn migrate_independent_lans_and_preserve_legacy_bindings() {
    let db = legacy_db().await;
    db.execute_unprepared(r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type, controller_name, update_at) VALUES
            ('spare', 'lan', '{"t":"no_need_to_create"}', NULL, 1),
            ('uplink', 'wan', '{"t":"no_need_to_create"}', NULL, 2),
            ('trunk', 'lan', '{"t":"no_need_to_create"}', 'br_lan', 8),
            ('br_lan', 'lan', '{"t":"bridge"}', NULL, 3),
            ('office', 'lan', '{"t":"bridge"}', NULL, 4),
            ('iot', 'lan', '{"t":"vlan","parent_iface_name":"trunk","vlan_id":1}', NULL, 5),
            ('lan7', 'lan', '{"t":"no_need_to_create"}', NULL, 6),
            ('guest', 'lan', '{"t":"bridge"}', NULL, 7),
            ('wifi0', 'undefined', '{"t":"no_need_to_create"}', 'guest', 9),
            ('custom', 'undefined', '{"t":"vlan","parent_iface_name":"trunk","vlan_id":20}', 'guest', 10),
            ('ct0', 'lan', '{"t":"bridge"}', NULL, 11);
        INSERT INTO container_networks (id, name, bridge_name, gateway, prefix)
            VALUES (randomblob(16), 'container', 'ct0', '10.0.0.1', 24);
        INSERT INTO dhcp_v4_server_configs (iface_name, enable, ip_range_start, server_ip_addr, network_mask, update_at)
            VALUES ('guest', 0, '10.1.1.100', '10.1.1.1', 24, 42);
        INSERT INTO lan_ipv6_service_configs_v2 (iface_name, enable, config)
            VALUES ('guest', 1, '{"test":123}'), ('iot', 0, '{}');
        INSERT INTO route_lan_service_configs (iface_name, enable)
            VALUES ('guest', 1), ('lan7', 0), ('missing', 0), ('uplink', 0);
        INSERT INTO enrolled_devices (id, name, iface_name, mac, tag, update_at) VALUES
            (randomblob(16), 'phone', 'guest', '02:00:00:00:00:01', '[]', 1),
            (randomblob(16), 'tablet', 'guest', '02:00:00:00:00:02', '[]', 2),
            (randomblob(16), 'global', NULL, '02:00:00:00:00:03', '[]', 3),
            (randomblob(16), 'old', 'missing', '02:00:00:00:00:04', '[]', 4);
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();

    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_networks").await, 6);
    assert_eq!(scalar(&db,"SELECT COUNT(*) FROM lan_networks WHERE mode='interface' AND vid IS NULL AND name=iface_name").await,6);
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_networks WHERE create_bridge").await, 3);
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_network_members WHERE NOT tagged").await, 3);
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM net_iface_configs WHERE controller_name IS NOT NULL")
            .await,
        0
    );
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_networks WHERE enable_routing").await, 1);
    assert_eq!(
        scalar(
            &db,
            "SELECT COUNT(*) FROM net_iface_configs i
            JOIN lan_network_members m ON m.iface_name = i.name
            JOIN lan_networks n ON n.id = m.lan_network_id
            WHERE n.iface_name = 'guest' AND i.zone_type = 'lan' AND i.controller_name IS NULL"
        )
        .await,
        2
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT COUNT(*) FROM net_iface_configs WHERE name = 'trunk' AND zone_type = 'lan'"
        )
        .await,
        1
    );
    down_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM net_iface_configs").await, 11);
    assert_eq!(scalar(&db,"SELECT COUNT(*) FROM net_iface_configs WHERE controller_name='guest' AND zone_type='undefined'").await,2);
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM net_iface_configs WHERE name='trunk' AND controller_name='br_lan' AND zone_type='lan'").await, 1);
}

#[tokio::test]
async fn wan_route_conflict_does_not_reassign_a_bridge_port() {
    let db = legacy_db().await;
    db.execute_unprepared(
        r#"
        INSERT INTO net_iface_configs(name, zone_type, create_dev_type, controller_name) VALUES
          ('br_lan','lan','{"t":"bridge"}',NULL),
          ('uplink','undefined','{"t":"no_need_to_create"}','br_lan');
        INSERT INTO route_wan_service_configs(iface_name,enable) VALUES ('uplink',1);
    "#,
    )
    .await
    .unwrap();
    let error = up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap_err();
    assert!(error.to_string().contains("unsupported LAN member uplink"), "{error}");
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM net_iface_configs WHERE name='uplink' AND controller_name='br_lan' AND zone_type='undefined'").await, 1);
}

#[tokio::test]
async fn split_routes_preserves_order_orphans_and_explicit_opt_out() {
    let db = legacy_db().await;
    db.execute_unprepared(r#"
    INSERT INTO net_iface_configs(name,zone_type,create_dev_type) VALUES
      ('eth0','lan','{"t":"no_need_to_create"}'),('br0','lan','{"t":"bridge"}');
    INSERT INTO lan_ipv6_service_configs_v2(iface_name,enable) VALUES ('eth0',1),('br0',1);
    INSERT INTO route_lan_service_configs(iface_name,enable,update_at,static_routes) VALUES
      ('eth0',0,123,'[{"next_hop":"192.168.0.1","subnet":"10.0.0.0","sub_prefix":8},{"next_hop":"fe80::1","subnet":"fd00::","sub_prefix":64}]'),
      ('old',1,456,'[{"next_hop":"fe80::2","subnet":"fd01::","sub_prefix":64}]'),
      ('empty',1,789,'[]'),('unset',0,999,NULL);
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db, Some(3)).await.unwrap();
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM lan_networks WHERE enable_routing AND iface_name='br0'")
            .await,
        1
    );
    assert_eq!(scalar(&db,"SELECT COUNT(*) FROM static_routes r JOIN lan_networks n ON n.id=r.lan_network_id WHERE NOT r.enable AND NOT n.enable_routing AND r.update_at=123").await,2);
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM static_routes WHERE lan_network_id IS NULL AND enable")
            .await,
        1
    );
    down_transactional::<Migrator, _>(&db, Some(3)).await.unwrap();
    assert_eq!(scalar(&db,"SELECT COUNT(*) FROM route_lan_service_configs WHERE iface_name='eth0' AND json_extract(static_routes,'$[1].next_hop')='fe80::1' AND NOT enable").await,1);
    assert_eq!(scalar(&db,"SELECT COUNT(*) FROM route_lan_service_configs WHERE (iface_name='empty' AND static_routes='[]') OR (iface_name='unset' AND static_routes IS NULL) OR (iface_name='old' AND update_at=456)").await,3);
}

#[tokio::test]
async fn upgrade_from_0283_adopts_external_docker_bridge_and_preserves_services() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    let steps = Migrator::migrations()
        .iter()
        .position(|m| m.name() == "m20261127_000000_wan_link_pd_default_router")
        .unwrap();
    up_transactional::<Migrator, _>(&db, Some(steps as u32)).await.unwrap();
    db.execute_unprepared(r#"
        INSERT INTO lan_ipv6_service_configs_v2 (iface_name,enable,config,update_at)
            VALUES ('docker0',1,'{"mode":"slaac","prefix_groups":[]}',123),('gone',1,'{}',987);
        INSERT INTO dhcp_v4_server_configs (iface_name,enable,ip_range_start,server_ip_addr,network_mask,
            network_start,network_end,update_at,custom_options)
            VALUES ('docker0',0,'172.17.0.2','172.17.0.1',16,2886795264,2886860799,124,'[{"test":42}]');
        INSERT INTO route_lan_service_configs (iface_name,enable,static_routes)
            VALUES ('docker0',0,'[{"next_hop":"fe80::1","subnet":"fd00::","sub_prefix":64}]');
        INSERT INTO enrolled_devices (id,name,iface_name,mac,tag,update_at)
            VALUES (randomblob(16),'test','docker0','02:00:00:00:00:01','[" IoT ","iot","Office"," "]',1),
                   (randomblob(16),'phone',NULL,'02:00:00:00:00:02','["IOT"]',2);
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db, None).await.unwrap();
    let linked = r#"
        SELECT COUNT(*) FROM lan_networks n
        JOIN net_iface_configs i ON i.name=n.iface_name
        JOIN lan_ipv6_service_configs_v2 v6 ON v6.lan_network_id=n.id
        JOIN dhcp_v4_server_configs v4 ON v4.lan_network_id=n.id
        JOIN static_routes r ON r.lan_network_id=n.id
        JOIN enrolled_devices d ON d.lan_network_id=n.id
        WHERE n.name='docker0' AND n.mode='interface' AND n.iface_name='docker0'
          AND NOT n.create_bridge AND NOT n.enable_routing
          AND i.lifecycle='external' AND i.zone_type='lan' AND NOT i.enable_in_boot
          AND i.controller_name IS NULL AND json_extract(i.create_dev_type,'$.t')='bridge'
          AND v6.enable AND v6.update_at=123 AND json_extract(v6.config,'$.mode')='slaac'
          AND NOT v4.enable AND v4.update_at=124 AND v4.network_end=2886860799
          AND v4.ip_range_end IS NULL AND json_extract(v4.custom_options,'$[0].test')=42
    "#;
    assert_eq!(scalar(&db, linked).await, 1);
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM device_tags").await, 2);
    assert_eq!(
        scalar(&db, "SELECT COUNT(DISTINCT json_extract(tag,'$[0]')) FROM enrolled_devices").await,
        1
    );
    assert_eq!(
        scalar(&db, "SELECT json_array_length(tag) FROM enrolled_devices WHERE name='test'").await,
        2
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT COUNT(*) FROM enrolled_devices WHERE name='test' AND NOT show_in_topology AND json_extract(icon,'$.t')='preset' AND json_extract(icon,'$.name')='generic'"
        )
        .await,
        1
    );
    for table in ["lan_network_members", "lan_legacy_bridges"] {
        assert_eq!(scalar(&db, &format!("SELECT COUNT(*) FROM {table}")).await, 0);
    }
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM orphan_lan_services").await, 1);
    let unrelated = "SELECT COUNT(*) FROM orphan_lan_services WHERE iface_name='gone'";
    assert_eq!(scalar(&db, unrelated).await, 1);

    let rollback_steps = Migrator::migrations().len() - steps;
    down_transactional::<Migrator, _>(&db, Some(rollback_steps as u32)).await.unwrap();
    assert_eq!(
        scalar(&db, r#"SELECT COUNT(*) FROM enrolled_devices WHERE tag='["IoT","Office"]'"#).await,
        1
    );
    let external = "SELECT COUNT(*) FROM net_iface_configs
        WHERE name='docker0' AND create_dev_type='no_need_to_create'";
    assert_eq!(scalar(&db, external).await, 1);
    for table in [
        "dhcp_v4_server_configs",
        "lan_ipv6_service_configs_v2",
        "route_lan_service_configs",
        "enrolled_devices",
    ] {
        assert_eq!(
            scalar(&db, &format!("SELECT COUNT(*) FROM {table} WHERE iface_name='docker0'")).await,
            1
        );
    }
}

#[tokio::test]
async fn disabled_docker_service_reuses_an_existing_interface() {
    let db = legacy_db().await;
    db.execute_unprepared(r#"
        INSERT INTO net_iface_configs (name,zone_type,enable_in_boot,update_at)
            VALUES ('docker0','undefined',1,7);
        INSERT INTO lan_ipv6_service_configs_v2 (iface_name,enable,config) VALUES ('docker0',0,'{}');
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db, None).await.unwrap();
    let saved = "SELECT COUNT(*) FROM net_iface_configs WHERE name='docker0'
        AND lifecycle='external' AND zone_type='lan' AND enable_in_boot AND update_at=7";
    assert_eq!(scalar(&db, saved).await, 1);
    let linked = "SELECT COUNT(*) FROM lan_networks n JOIN lan_ipv6_service_configs_v2 s
        ON n.id=s.lan_network_id WHERE n.iface_name='docker0' AND NOT n.create_bridge
        AND NOT n.enable_routing AND NOT s.enable";
    assert_eq!(scalar(&db, linked).await, 1);
}

#[tokio::test]
async fn skip_docker_without_services_or_with_a_wan_conflict() {
    for sql in [
        "INSERT INTO route_lan_service_configs (iface_name,enable) VALUES ('docker0',1)",
        "INSERT INTO route_wan_service_configs (iface_name,enable) VALUES ('docker0',1);
         INSERT INTO lan_ipv6_service_configs_v2 (iface_name,enable) VALUES ('docker0',1)",
    ] {
        let db = legacy_db().await;
        db.execute_unprepared(sql).await.unwrap();
        up_transactional::<Migrator, _>(&db, None).await.unwrap();
        assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_networks").await, 0);
        assert_eq!(scalar(&db, "SELECT COUNT(*) FROM net_iface_configs").await, 0);
    }
}
