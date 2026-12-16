use super::{DEVICES, Migration, SERVICES};
use crate::{
    Migrator,
    runner::{down_transactional, up_transactional},
};
use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement},
};

async fn count(db: &DatabaseConnection, sql: &str) -> i64 {
    db.query_one(Statement::from_string(db.get_database_backend(), sql))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index(0)
        .unwrap()
}

#[tokio::test]
async fn rekey_preserves_disabled_rows_orphans_and_device_scope() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    let steps = Migrator::migrations().iter().position(|m| m.name() == Migration.name()).unwrap();
    up_transactional::<Migrator, _>(&db, Some(steps as u32 - 1)).await.unwrap();
    db.execute_unprepared(r#"
        INSERT INTO net_iface_configs (name, zone_type, create_dev_type)
            VALUES ('office','lan','{"t":"bridge"}');
        INSERT INTO dhcp_v4_server_configs (iface_name,enable,ip_range_start,server_ip_addr,network_mask,update_at,custom_options)
            VALUES ('office',0,'10.0.0.10','10.0.0.1',24,123,'[]'),
                   ('gone',1,'10.1.0.10','10.1.0.1',24,456,'[{"test":1}]'),
                   ('gone2',1,'10.2.0.10','10.2.0.1',24,789,'[]');
        INSERT INTO lan_ipv6_service_configs_v2 (iface_name,enable,config)
            VALUES ('office',1,'{"test":42}'), ('gone',0,'{"test":43}');
        INSERT INTO route_lan_service_configs (iface_name,enable,static_routes)
            VALUES ('office',1,'[]'), ('gone',1,NULL);
        INSERT INTO enrolled_devices (id,name,iface_name,mac,tag,update_at)
            VALUES (randomblob(16),'phone','office','02:00:00:00:00:01','[]',1),
                   (randomblob(16),'old','gone','02:00:00:00:00:02','[]',2),
                   (randomblob(16),'empty',NULL,'02:00:00:00:00:03','[]',3);
    "#).await.unwrap();
    up_transactional::<Migrator, _>(&db, Some(2)).await.unwrap();
    let schema = SchemaManager::new(&db);
    for table in SERVICES.into_iter().chain([DEVICES]) {
        assert!(!schema.has_column(table, "iface_name").await.unwrap());
        assert_eq!(count(&db,&format!("SELECT COUNT(*) FROM {table} s JOIN lan_networks n ON n.id=s.lan_network_id WHERE n.name='office'")).await,1);
    }
    for table in SERVICES {
        assert_eq!(count(&db,&format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name='lan_network_id' AND pk=1 AND [notnull]=1")).await,1);
    }
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM enrolled_devices WHERE lan_network_id IS NULL").await,
        2
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM orphan_lan_services").await, 4);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM dhcp_v4_server_configs WHERE enable=0 AND update_at=123")
            .await,
        1
    );
    db.execute_unprepared("UPDATE lan_networks SET name='renamed'").await.unwrap();
    down_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM enrolled_devices WHERE name='old' AND iface_name='gone'")
            .await,
        1
    );
    assert_eq!(count(&db,"SELECT COUNT(*) FROM dhcp_v4_server_configs WHERE iface_name='gone' AND update_at=456 AND json_extract(custom_options,'$[0].test')=1").await,1);
    assert_eq!(count(&db,"SELECT COUNT(*) FROM route_lan_service_configs WHERE iface_name='gone' AND static_routes IS NULL").await,1);
    assert_eq!(count(&db,"SELECT COUNT(*) FROM lan_ipv6_service_configs_v2 WHERE iface_name='office' AND json_extract(config,'$.test')=42").await,1);
    assert_eq!(count(&db,"SELECT COUNT(*) FROM lan_ipv6_service_configs_v2 WHERE iface_name='gone' AND json_extract(config,'$.test')=43").await,1);
    up_transactional::<Migrator, _>(&db, Some(1)).await.unwrap();
    assert_eq!(count(&db, "SELECT COUNT(*) FROM orphan_lan_services").await, 4);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM lan_network_legacy_names WHERE iface_name='office'").await,
        1
    );
}
