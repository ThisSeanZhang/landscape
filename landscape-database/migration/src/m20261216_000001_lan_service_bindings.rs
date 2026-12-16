//! Move the three independent LAN service keys from interface names to LAN UUIDs.
//! The preceding migration maps legacy interfaces, including disabled services.
//! Never promote an unresolved device binding into a global one.
use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, DbBackend, Statement},
};

mod orphan;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

#[derive(DeriveMigrationName)]
pub struct Migration;

const DHCP: &str = "dhcp_v4_server_configs";
const IPV6: &str = "lan_ipv6_service_configs_v2";
const ROUTES: &str = "route_lan_service_configs";
const DEVICES: &str = "enrolled_devices";
const SERVICES: [&str; 3] = [DHCP, IPV6, ROUTES];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // Only unassigned rows live here. A separate row per service keeps
        // the live tables keyed by LAN ID even with multiple missing LANs.
        manager
            .create_table(
                Table::create()
                    .table(Alias::new("orphan_lan_services"))
                    .col(ColumnDef::new(Alias::new("id")).uuid().not_null().primary_key())
                    .col(
                        ColumnDef::new(Alias::new("kind")).string_len(16).not_null().check(
                            Expr::col(Alias::new("kind")).is_in(["dhcp_v4", "ipv6", "route"]),
                        ),
                    )
                    .col(ColumnDef::new(Alias::new("iface_name")).string().not_null())
                    .col(ColumnDef::new(Alias::new("enable")).boolean().not_null())
                    .col(ColumnDef::new(Alias::new("config")).text().not_null())
                    .col(ColumnDef::new(Alias::new("update_at")).double().not_null())
                    .index(
                        Index::create()
                            .unique()
                            .col(Alias::new("kind"))
                            .col(Alias::new("iface_name")),
                    )
                    .to_owned(),
            )
            .await?;
        db.execute_unprepared("UPDATE enrolled_devices SET lan_network_id=NULL
            WHERE NOT EXISTS (SELECT 1 FROM lan_networks n WHERE n.id=enrolled_devices.lan_network_id)").await?;
        db.execute_unprepared(
            "CREATE TABLE lan_legacy_device_names AS
            SELECT id, iface_name FROM enrolled_devices WHERE lan_network_id IS NULL
            AND iface_name IS NOT NULL",
        )
        .await?;

        // Preserve the actual L3 device across display-name changes and downgrades.
        db.execute_unprepared(
            "CREATE TABLE lan_network_legacy_names AS
            SELECT n.id AS lan_network_id, i.name AS iface_name
            FROM lan_networks n
            LEFT JOIN dhcp_v4_server_configs d ON d.lan_network_id=n.id
            LEFT JOIN lan_ipv6_service_configs_v2 v ON v.lan_network_id=n.id
            LEFT JOIN route_lan_service_configs r ON r.lan_network_id=n.id
            JOIN net_iface_configs i ON i.name=COALESCE(d.iface_name,v.iface_name,r.iface_name,n.name)
            WHERE i.zone_type='lan' AND i.controller_name IS NULL",
        )
        .await?;
        db.execute_unprepared(
            "CREATE UNIQUE INDEX idx_legacy_lan ON lan_network_legacy_names(lan_network_id)",
        )
        .await?;
        db.execute_unprepared(
            "CREATE UNIQUE INDEX idx_legacy_iface ON lan_network_legacy_names(iface_name)",
        )
        .await?;
        for table in SERVICES {
            rebuild(manager, table, true).await?;
        }
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(DEVICES))
                    .drop_column(Alias::new("iface_name"))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // Networks created after upgrade have no old interface. Use the
        // corresponding logical device name for these networks only.
        let dev_name = match db.get_database_backend() {
            DbBackend::MySql => "CONCAT('ld_sw.', vid)",
            _ => "'ld_sw.' || vid",
        };
        db.execute_unprepared(&format!(
            "INSERT INTO lan_network_legacy_names (lan_network_id, iface_name)
            SELECT id, {dev_name} FROM lan_networks n WHERE NOT EXISTS
            (SELECT 1 FROM lan_network_legacy_names l WHERE l.lan_network_id=n.id)"
        ))
        .await?;
        for table in SERVICES {
            rebuild(manager, table, false).await?;
        }
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(DEVICES))
                    .add_column(ColumnDef::new(Alias::new("iface_name")).string().null())
                    .to_owned(),
            )
            .await?;
        db.execute_unprepared(
            "UPDATE enrolled_devices SET iface_name =
            (SELECT l.iface_name FROM lan_network_legacy_names l
             WHERE l.lan_network_id=enrolled_devices.lan_network_id)
            WHERE lan_network_id IS NOT NULL",
        )
        .await?;
        db.execute_unprepared(
            "UPDATE enrolled_devices SET iface_name =
            (SELECT l.iface_name FROM lan_legacy_device_names l WHERE l.id=enrolled_devices.id)
            WHERE lan_network_id IS NULL",
        )
        .await?;
        db.execute_unprepared("DROP TABLE lan_legacy_device_names").await?;
        db.execute_unprepared("DROP TABLE lan_network_legacy_names").await?;
        db.execute_unprepared("DROP TABLE orphan_lan_services").await?;
        Ok(())
    }
}

// SQLite cannot replace a primary key with ALTER COLUMN. Copy every payload
// column directly in SQL, retaining JSON, original timestamps and nullable fields.
async fn rebuild(manager: &SchemaManager<'_>, table: &str, up: bool) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let mut schema = Table::create();
    schema.table(Alias::new("lan_service_copy"));
    if up {
        schema.col(ColumnDef::new(Alias::new("lan_network_id")).uuid().not_null().primary_key());
    } else {
        schema
            .col(ColumnDef::new(Alias::new("iface_name")).string().not_null().primary_key())
            .col(ColumnDef::new(Alias::new("lan_network_id")).uuid().null());
    }
    schema.col(ColumnDef::new(Alias::new("enable")).boolean().not_null());
    let mut timestamp = ColumnDef::new(Alias::new("update_at"));
    timestamp.double().not_null();
    if table != DHCP {
        timestamp.default(0.0);
    }
    schema.col(&mut timestamp);
    let fields = match table {
        DHCP => {
            use crate::tables::dhcp_v4_server::DHCPv4ServerConfigs as D;
            schema
                .col(ColumnDef::new(D::IpRangeStart).string().not_null())
                .col(ColumnDef::new(D::IpRangeEnd).string().null())
                .col(ColumnDef::new(D::ServerIpAddr).string().not_null())
                .col(ColumnDef::new(D::NetworkMask).tiny_unsigned().not_null())
                .col(ColumnDef::new(D::AddressLeaseTime).unsigned().null())
                .col(ColumnDef::new(D::MacBindingRecords).json().null())
                .col(ColumnDef::new(D::NetworkStart).unsigned().not_null().default(0))
                .col(ColumnDef::new(D::NetworkEnd).unsigned().not_null().default(0))
                .col(ColumnDef::new(D::CustomOptions).json().not_null().default("[]"));
            "ip_range_start, ip_range_end, server_ip_addr, network_mask, address_lease_time,
             mac_binding_records, network_start, network_end, custom_options"
        }
        IPV6 => {
            schema.col(ColumnDef::new(Alias::new("config")).json().null());
            "config"
        }
        ROUTES => {
            schema.col(ColumnDef::new(Alias::new("static_routes")).json().null());
            "static_routes"
        }
        _ => unreachable!(),
    };
    manager.create_table(schema).await?;
    let kind = match table {
        DHCP => "dhcp_v4",
        IPV6 => "ipv6",
        ROUTES => "route",
        _ => unreachable!(),
    };
    let columns = fields;
    let fields = format!("lan_network_id, enable, update_at, {fields}");
    if up {
        let assigned = "EXISTS (SELECT 1 FROM lan_networks n WHERE n.id=s.lan_network_id)";
        let sql = format!(
            "SELECT iface_name,enable,update_at,{columns} FROM {table} s WHERE NOT {assigned}"
        );
        for row in db.query_all(Statement::from_string(db.get_database_backend(), sql)).await? {
            orphan::save(db, kind, row).await?;
        }
        db.execute_unprepared(&format!(
            "INSERT INTO lan_service_copy ({fields})
            SELECT {fields} FROM {table} s WHERE {assigned}"
        ))
        .await?;
    } else {
        db.execute_unprepared(&format!("INSERT INTO lan_service_copy (iface_name, {fields})
            SELECT (SELECT l.iface_name FROM lan_network_legacy_names l WHERE l.lan_network_id=s.lan_network_id),
            {fields} FROM {table} s")).await?;
        orphan::restore(db, kind, columns).await?;
    }
    manager.drop_table(Table::drop().table(Alias::new(table)).to_owned()).await?;
    manager
        .rename_table(
            Table::rename().table(Alias::new("lan_service_copy"), Alias::new(table)).to_owned(),
        )
        .await?;
    if !up {
        manager
            .create_index(
                Index::create()
                    .table(Alias::new(table))
                    .name(format!("idx_{table}_lan_network_id"))
                    .col(Alias::new("lan_network_id"))
                    .unique()
                    .to_owned(),
            )
            .await?;
    }
    Ok(())
}
