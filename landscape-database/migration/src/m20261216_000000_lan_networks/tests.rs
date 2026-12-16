use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement},
};

use super::{Migration, bindings};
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
    for (name, vid) in
        [("br_lan", 2), ("guest", 3), ("office", 4), ("iot", 5), ("lan7", 6), ("spare", 7)]
    {
        assert_eq!(
            scalar(&db, &format!("SELECT vid FROM lan_networks WHERE name='{name}'")).await,
            vid
        );
    }
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_network_members").await, 6);
    for (vid, port) in
        [(2, "trunk"), (3, "custom"), (3, "wifi0"), (5, "iot"), (6, "lan7"), (7, "spare")]
    {
        assert_eq!(
            scalar(
                &db,
                &format!(
                    "SELECT tagged FROM lan_network_members m JOIN lan_networks n
            ON m.lan_network_id=n.id WHERE n.vid={vid} AND m.iface_name='{port}'"
                )
            )
            .await,
            0
        );
    }
    for table in bindings() {
        let sql = format!(
            "SELECT COUNT(*) FROM {table} t JOIN lan_networks n ON n.id=t.lan_network_id WHERE t.iface_name=n.name AND n.vid=3"
        );
        assert_eq!(scalar(&db, &sql).await, if table == "enrolled_devices" { 2 } else { 1 });
        assert_eq!(
            scalar(&db, &format!("SELECT COUNT(*) FROM pragma_foreign_key_list('{table}')")).await,
            0
        );
    }
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM enrolled_devices WHERE lan_network_id IS NULL AND (iface_name IS NULL OR iface_name='missing')").await, 2);
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM route_lan_service_configs WHERE lan_network_id IS NULL")
            .await,
        2
    );
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM pragma_foreign_key_list('lan_network_members')").await,
        0
    );
    // Neither two native LANs on one port nor two rows for the same port on one LAN are legal.
    for sql in [
        "INSERT INTO lan_network_members SELECT id, 'trunk', 0, 0 FROM lan_networks WHERE vid=4",
        "INSERT INTO lan_network_members SELECT id, 'wifi0', 1, 0 FROM lan_networks WHERE vid=3",
        "UPDATE lan_networks SET vid=3 WHERE vid=4",
        "UPDATE lan_networks SET vid=4095 WHERE vid=4",
    ] {
        assert!(db.execute_unprepared(sql).await.is_err(), "{sql}");
    }

    down_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    let manager = SchemaManager::new(&db);
    assert!(!manager.has_table("lan_networks").await.unwrap());
    assert!(!manager.has_table("lan_network_members").await.unwrap());
    for table in bindings() {
        assert!(!manager.has_column(table, "lan_network_id").await.unwrap());
    }
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM dhcp_v4_server_configs WHERE iface_name='guest' AND enable=0 AND update_at=42").await, 1);
    assert_eq!(
        scalar(
            &db,
            r#"SELECT COUNT(*) FROM lan_ipv6_service_configs_v2 WHERE config='{"test":123}'"#
        )
        .await,
        1
    );
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM net_iface_configs WHERE controller_name='guest'").await,
        2
    );
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT vid FROM lan_networks WHERE name='br_lan'").await, 2);
}

#[tokio::test]
async fn duplicate_explicit_vid_does_not_merge_networks() {
    let db = legacy_db().await;
    db.execute_unprepared(
        r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type) VALUES
            ('p0', 'lan', '{"t":"no_need_to_create"}'),
            ('p1', 'lan', '{"t":"no_need_to_create"}'),
            ('a', 'lan', '{"t":"vlan","parent_iface_name":"p0","vlan_id":33}'),
            ('b', 'lan', '{"t":"vlan","parent_iface_name":"p1","vlan_id":33}');
    "#,
    )
    .await
    .unwrap();
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT COUNT(DISTINCT vid) FROM lan_networks").await, 4);
    assert_eq!(
        scalar(
            &db,
            "SELECT COUNT(*) FROM lan_network_members m JOIN lan_networks n
        ON m.lan_network_id=n.id WHERE m.iface_name=n.name AND m.tagged=0"
        )
        .await,
        4
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT COUNT(*) FROM net_iface_configs
        WHERE json_extract(create_dev_type, '$.vlan_id')=33"
        )
        .await,
        2
    );
}

#[tokio::test]
async fn vlan_member_does_not_claim_its_parent() {
    let db = legacy_db().await;
    db.execute_unprepared(
        r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type, controller_name) VALUES
            ('public', 'wan', '{"t":"bridge"}', NULL),
            ('p0', 'undefined', '{"t":"no_need_to_create"}', 'public'),
            ('iot', 'lan', '{"t":"vlan","parent_iface_name":"p0","vlan_id":22}', NULL);
    "#,
    )
    .await
    .unwrap();
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_network_members").await, 1);
    assert_eq!(
        scalar(&db, "SELECT COUNT(*) FROM lan_network_members WHERE iface_name='iot' AND tagged=0")
            .await,
        1
    );
}

#[tokio::test]
async fn one_bridge_can_have_different_wire_tags() {
    let db = legacy_db().await;
    db.execute_unprepared(
        r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type, controller_name) VALUES
            ('office', 'lan', '{"t":"bridge"}', NULL),
            ('p0', 'undefined', '{"t":"no_need_to_create"}', NULL),
            ('first', 'lan', '{"t":"vlan","parent_iface_name":"p0","vlan_id":22}', 'office'),
            ('second', 'undefined', '{"t":"vlan","parent_iface_name":"p0","vlan_id":44}', 'office');
    "#,
    )
    .await
    .unwrap();
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT COUNT(*) FROM lan_networks").await, 1);
    assert_eq!(
        scalar(
            &db,
            "SELECT COUNT(*) FROM lan_network_members
        WHERE iface_name IN ('first','second') AND tagged=0"
        )
        .await,
        2
    );
}

#[tokio::test]
async fn allocation_skips_other_zones_and_wan_tags() {
    let db = legacy_db().await;
    db.execute_unprepared(r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type) VALUES
            ('br_lan', 'lan', '{"t":"bridge"}'),
            ('outside', 'wan', '{"t":"vlan","parent_iface_name":"p0","vlan_id":1}');
        INSERT INTO wan_links (id, name, attach_iface_name, link_chain_id, kind, v4, pd, nat, firewall, mss, vlan)
        VALUES (randomblob(16), 'a', 'p1', 1, '{}', '{}', '{}', '{}', '{}', '{}', '{"t":"single","vid":2}'),
               (randomblob(16), 'b', 'p2', 2, '{}', '{}', '{}', '{}', '{}', '{}', '{"t":"qinq","s_vid":3,"c_vid":4}');
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT vid FROM lan_networks WHERE name='br_lan'").await, 5);
}

#[tokio::test]
async fn exhaustion_rolls_back_instead_of_reusing_wire_vids() {
    let db = legacy_db().await;
    db.execute_unprepared(r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type)
            VALUES ('br_lan', 'lan', '{"t":"bridge"}');
        WITH RECURSIVE tags(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM tags WHERE n<4094)
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type)
            SELECT 'p0.'||n, 'undefined', json_object('t','vlan','parent_iface_name','p0','vlan_id',n) FROM tags;
    "#).await.unwrap();
    let err = up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap_err();
    assert!(err.to_string().contains("no free VID for LAN br_lan"), "{err}");
    assert!(!SchemaManager::new(&db).has_table("lan_networks").await.unwrap());
    db.execute_unprepared("DELETE FROM net_iface_configs WHERE name='p0.888'").await.unwrap();
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(scalar(&db, "SELECT vid FROM lan_networks").await, 888);
}
