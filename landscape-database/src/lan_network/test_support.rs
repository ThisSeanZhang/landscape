//! Old on-disk configuration shared by the database and netns upgrade tests.
use std::path::Path;

pub async fn create_legacy_lan_db(path: &Path) -> Result<(), sea_orm::DbErr> {
    use migration::Migrator;
    use migration::MigratorTrait;
    use sea_orm::ConnectionTrait;
    let db = sea_orm::Database::connect(format!("sqlite://{}?mode=rwc", path.display())).await?;
    let start = Migrator::migrations()
        .iter()
        .position(|m| m.name() == "m20261216_000000_lan_networks")
        .unwrap();
    migration::runner::up_transactional::<Migrator, _>(&db, Some(start as u32)).await?;
    db.execute_unprepared(r#"
        INSERT INTO net_iface_configs(name,zone_type,create_dev_type,controller_name) VALUES
          ('br_lan','lan','{"t":"bridge"}',NULL),
          ('p0','undefined','{"t":"no_need_to_create"}','br_lan'),
          ('p1','lan','{"t":"no_need_to_create"}','br_lan'),
          ('p2','lan','{"t":"no_need_to_create"}',NULL),
          ('cold','lan','{"t":"bridge"}',NULL);
        INSERT INTO dhcp_v4_server_configs (iface_name,enable,ip_range_start,server_ip_addr,network_mask,update_at,custom_options)
          VALUES ('br_lan',1,'10.0.1.12','10.0.1.1',24,123,'[]'),
                 ('p2',1,'10.0.2.12','10.0.2.1',24,123,'[]');
        INSERT INTO route_lan_service_configs (iface_name,enable) VALUES ('br_lan',1);
    "#).await?;
    db.close().await?;
    Ok(())
}
