//! Only the rows without a LAN need to be serialized. Keep the original
//! DHCP storage columns as well so a downgrade restores the entire row.
use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, QueryResult},
};
use serde_json::{Value as Json, json};

pub(super) async fn save(
    db: &impl ConnectionTrait,
    kind: &str,
    row: QueryResult,
) -> Result<(), DbErr> {
    let payload = match kind {
        "dhcp_v4" => json!({
            "ip_range_start":row.try_get::<String>("","ip_range_start")?,
            "ip_range_end":row.try_get::<Option<String>>("","ip_range_end")?,
            "server_ip_addr":row.try_get::<String>("","server_ip_addr")?,
            "network_mask":row.try_get::<u8>("","network_mask")?,
            "address_lease_time":row.try_get::<Option<u32>>("","address_lease_time")?,
            "mac_binding_records":row.try_get::<Option<Json>>("","mac_binding_records")?,
            "network_start":row.try_get::<u32>("","network_start")?,
            "network_end":row.try_get::<u32>("","network_end")?,
            "custom_options":row.try_get::<Json>("","custom_options")?,
        }),
        "ipv6" => row.try_get::<Option<Json>>("", "config")?.unwrap_or(Json::Null),
        "route" => row.try_get::<Option<Json>>("", "static_routes")?.unwrap_or(Json::Null),
        _ => unreachable!(),
    };
    let insert = Query::insert()
        .into_table(Alias::new("orphan_lan_services"))
        .columns(["id", "kind", "iface_name", "enable", "config", "update_at"].map(Alias::new))
        .values_panic([
            uuid::Uuid::new_v4().into(),
            kind.into(),
            row.try_get::<String>("", "iface_name")?.into(),
            row.try_get::<bool>("", "enable")?.into(),
            payload.to_string().into(),
            row.try_get::<f64>("", "update_at")?.into(),
        ])
        .to_owned();
    db.execute(db.get_database_backend().build(&insert)).await?;
    Ok(())
}

pub(super) async fn restore(
    db: &impl ConnectionTrait,
    kind: &str,
    columns: &str,
) -> Result<(), DbErr> {
    let backend = db.get_database_backend();
    let query = Query::select()
        .column(Asterisk)
        .from(Alias::new("orphan_lan_services"))
        .and_where(Expr::col(Alias::new("kind")).eq(kind))
        .to_owned();
    for row in db.query_all(backend.build(&query)).await? {
        let payload: Json = serde_json::from_str(&row.try_get::<String>("", "config")?)
            .map_err(|e| DbErr::Custom(e.to_string()))?;
        let mut values: Vec<SimpleExpr> = vec![
            row.try_get::<String>("", "iface_name")?.into(),
            row.try_get::<bool>("", "enable")?.into(),
            row.try_get::<f64>("", "update_at")?.into(),
        ];
        let mut names = vec!["iface_name", "enable", "update_at"];
        for field in columns.split(',').map(str::trim) {
            names.push(field);
            let v = &payload[field];
            values.push(match field {
                "ip_range_start" | "server_ip_addr" | "ip_range_end" => {
                    v.as_str().map(str::to_owned).into()
                }
                "network_mask" => v.as_u64().map(|n| n as u8).into(),
                "network_start" | "network_end" | "address_lease_time" => {
                    v.as_u64().map(|n| n as u32).into()
                }
                "mac_binding_records" | "custom_options" => {
                    (!v.is_null()).then(|| v.clone()).into()
                }
                "config" | "static_routes" => {
                    (!Json::is_null(&payload)).then(|| payload.clone()).into()
                }
                _ => unreachable!(),
            });
        }
        let insert = Query::insert()
            .into_table(Alias::new("lan_service_copy"))
            .columns(names.into_iter().map(Alias::new))
            .values_panic(values)
            .to_owned();
        db.execute(backend.build(&insert)).await?;
    }
    Ok(())
}
