//! Move DHCP and IPv6 LAN service keys from interface names to LAN UUIDs.
//! The preceding migration maps legacy interfaces, including disabled services.
//! Never promote an unresolved device binding into a global one.
use sea_orm_migration::{prelude::*, sea_orm::ConnectionTrait};

mod orphan;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

#[derive(DeriveMigrationName)]
pub struct Migration;

const DHCP: &str = "dhcp_v4_server_configs";
const IPV6: &str = "lan_ipv6_service_configs_v2";

const DEVICES: &str = "enrolled_devices";
const SERVICES: [&str; 2] = [DHCP, IPV6];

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
                        ColumnDef::new(Alias::new("kind"))
                            .string_len(16)
                            .not_null()
                            .check(Expr::col(Alias::new("kind")).is_in(["dhcp_v4", "ipv6"])),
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
        manager
            .create_table(
                Table::create()
                    .table(Alias::new("lan_legacy_device_names"))
                    .col(ColumnDef::new(Alias::new("id")).uuid().primary_key().not_null())
                    .col(ColumnDef::new(Alias::new("iface_name")).string().not_null())
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(DEVICES))
                    .add_column(ColumnDef::new(Alias::new("lan_network_id")).uuid().null())
                    .to_owned(),
            )
            .await?;
        migrate(manager, true).await?;
        let names = ["id", "iface_name"].map(Alias::new);
        let missing = Query::select()
            .columns(names.clone())
            .from(Alias::new(DEVICES))
            .and_where(Expr::col(Alias::new("iface_name")).is_not_null())
            .and_where(Expr::col(Alias::new("lan_network_id")).is_null())
            .to_owned();
        let archive = Query::insert()
            .into_table(Alias::new("lan_legacy_device_names"))
            .columns(names)
            .select_from(missing)
            .map_err(|e| DbErr::Custom(e.to_string()))?
            .to_owned();
        db.execute(db.get_database_backend().build(&archive)).await?;
        drop_key(manager, "iface_name").await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let backend = db.get_database_backend();
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new(DEVICES))
                    .add_column(ColumnDef::new(Alias::new("iface_name")).string().null())
                    .to_owned(),
            )
            .await?;
        migrate(manager, false).await?;
        let archive =
            Query::select().column(Asterisk).from(Alias::new("lan_legacy_device_names")).to_owned();
        for row in db.query_all(backend.build(&archive)).await? {
            let update = Query::update()
                .table(Alias::new(DEVICES))
                .value(Alias::new("iface_name"), row.try_get::<String>("", "iface_name")?)
                .and_where(Expr::col(Alias::new("id")).eq(row.try_get::<uuid::Uuid>("", "id")?))
                .and_where(Expr::col(Alias::new("lan_network_id")).is_null())
                .to_owned();
            db.execute(backend.build(&update)).await?;
        }
        for table in ["lan_legacy_device_names", "orphan_lan_services"] {
            manager.drop_table(Table::drop().table(Alias::new(table)).to_owned()).await?;
        }
        drop_key(manager, "lan_network_id").await
    }
}

async fn drop_key(manager: &SchemaManager<'_>, key: &str) -> Result<(), DbErr> {
    manager
        .alter_table(
            Table::alter().table(Alias::new(DEVICES)).drop_column(Alias::new(key)).to_owned(),
        )
        .await
}

pub(super) async fn bindings(
    db: &impl ConnectionTrait,
) -> Result<std::collections::BTreeMap<uuid::Uuid, String>, DbErr> {
    use crate::tables::lan_network::LanNetworks as N;
    let q = Query::select().columns([N::Id, N::IfaceName, N::Vid]).from(N::Table).to_owned();
    let mut names = std::collections::BTreeMap::new();
    for row in db.query_all(db.get_database_backend().build(&q)).await? {
        let name = match row.try_get::<Option<String>>("", "iface_name")? {
            Some(name) => name,
            None => format!("ld_sw.{}", row.try_get::<u16>("", "vid")?),
        };
        names.insert(row.try_get("", "id")?, name);
    }
    Ok(names)
}

async fn migrate(manager: &SchemaManager<'_>, up: bool) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let names = bindings(db).await?;
    for (&id, name) in &names {
        let mut update = Query::update();
        update.table(Alias::new(DEVICES));
        if up {
            update
                .value(Alias::new("lan_network_id"), id)
                .and_where(Expr::col(Alias::new("iface_name")).eq(name.clone()));
        } else {
            update
                .value(Alias::new("iface_name"), name.clone())
                .and_where(Expr::col(Alias::new("lan_network_id")).eq(id));
        }
        db.execute(db.get_database_backend().build(&update)).await?;
    }
    for table in SERVICES {
        rebuild(manager, table, up, &names).await?;
    }
    Ok(())
}

// SQLite cannot replace a primary key with ALTER COLUMN. Copy every payload
// column directly in SQL, retaining JSON, original timestamps and nullable fields.
async fn rebuild(
    manager: &SchemaManager<'_>,
    table: &str,
    up: bool,
    names: &std::collections::BTreeMap<uuid::Uuid, String>,
) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let mut schema = Table::create();
    schema.table(Alias::new("lan_service_copy"));
    if up {
        schema.col(ColumnDef::new(Alias::new("lan_network_id")).uuid().not_null().primary_key());
    } else {
        schema.col(ColumnDef::new(Alias::new("iface_name")).string().not_null().primary_key());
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
        _ => unreachable!(),
    };
    manager.create_table(schema).await?;
    let kind = match table {
        DHCP => "dhcp_v4",
        IPV6 => "ipv6",
        _ => unreachable!(),
    };
    let backend = db.get_database_backend();
    let src = if up { "iface_name" } else { "lan_network_id" };
    let dst = if up { "lan_network_id" } else { "iface_name" };
    let query = Query::select()
        .column(Alias::new(src))
        .columns(
            ["enable", "update_at"]
                .into_iter()
                .chain(fields.split(',').map(str::trim))
                .map(Alias::new),
        )
        .from(Alias::new(table))
        .to_owned();
    for row in db.query_all(backend.build(&query)).await? {
        let (key, value): (SimpleExpr, SimpleExpr) = if up {
            let name = row.try_get::<String>("", src)?;
            let Some((&id, _)) = names.iter().find(|(_, n)| **n == name) else {
                orphan::save(db, kind, row).await?;
                continue;
            };
            (name.into(), id.into())
        } else {
            let id = row.try_get::<uuid::Uuid>("", src)?;
            let name = names.get(&id).ok_or_else(|| DbErr::Custom(format!("missing LAN {id}")))?;
            (id.into(), name.clone().into())
        };
        let cols = ["enable", "update_at"].into_iter().chain(fields.split(',').map(str::trim));
        let select = Query::select()
            .expr(value)
            .columns(cols.clone().map(Alias::new))
            .from(Alias::new(table))
            .and_where(Expr::col(Alias::new(src)).eq(key))
            .to_owned();
        let copy = Query::insert()
            .into_table(Alias::new("lan_service_copy"))
            .columns(std::iter::once(dst).chain(cols).map(Alias::new))
            .select_from(select)
            .map_err(|e| DbErr::Custom(e.to_string()))?
            .to_owned();
        db.execute(backend.build(&copy)).await?;
    }
    if !up {
        orphan::restore(db, kind, fields).await?;
    }
    manager.drop_table(Table::drop().table(Alias::new(table)).to_owned()).await?;
    manager
        .rename_table(
            Table::rename().table(Alias::new("lan_service_copy"), Alias::new(table)).to_owned(),
        )
        .await?;
    Ok(())
}
