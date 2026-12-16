//! Split the old per-interface arrays into individually addressable routes.
use crate::{
    m20261216_000001_lan_service_bindings::bindings,
    tables::route::{RouteLanServiceConfigsV2 as Old, StaticRoutes as Route},
};
use sea_orm_migration::{prelude::*, sea_orm::ConnectionTrait};
use serde_json::{Value as Json, json};
use std::{collections::BTreeMap, net::IpAddr};
use uuid::Uuid;

#[derive(DeriveMigrationName)]
pub struct Migration;

// Downgrade metadata preserves empty service settings, orphan names and array order.
#[derive(DeriveIden)]
enum LanLegacyRouteGroups {
    Table,
    IfaceName,
    Enable,
    UpdateAt,
    RouteIds,
}
use LanLegacyRouteGroups as Group;

fn parse(route: &Json) -> Result<(IpAddr, IpAddr, u8), DbErr> {
    let invalid = || DbErr::Custom(format!("invalid legacy static route: {route}"));
    let ip =
        |key: &str| route[key].as_str().and_then(|s| s.parse::<IpAddr>().ok()).ok_or_else(invalid);
    let hop = ip("next_hop")?;
    let net = ip("subnet")?;
    let prefix = route["sub_prefix"].as_u64().ok_or_else(invalid)?;
    if hop.is_ipv4() != net.is_ipv4() || prefix > if net.is_ipv4() { 32 } else { 128 } {
        return Err(invalid());
    }
    Ok((hop, net, prefix as u8))
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Route::Table)
                    .col(ColumnDef::new(Route::Id).uuid().not_null().primary_key())
                    .col(ColumnDef::new(Route::Enable).boolean().not_null())
                    .col(ColumnDef::new(Route::LanNetworkId).uuid().null())
                    .col(ColumnDef::new(Route::NextHop).string().not_null())
                    .col(ColumnDef::new(Route::Subnet).string().not_null())
                    .col(ColumnDef::new(Route::SubPrefix).tiny_unsigned().not_null())
                    .col(ColumnDef::new(Route::UpdateAt).double().not_null())
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_static_routes_lan")
                    .table(Route::Table)
                    .col(Route::LanNetworkId)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(Group::Table)
                    .col(ColumnDef::new(Group::IfaceName).string().not_null().primary_key())
                    .col(ColumnDef::new(Group::Enable).boolean().not_null())
                    .col(ColumnDef::new(Group::UpdateAt).double().not_null())
                    .col(ColumnDef::new(Group::RouteIds).json().null())
                    .to_owned(),
            )
            .await?;
        let db = manager.get_connection();
        let backend = db.get_database_backend();
        let names = bindings(db).await?;
        let select = Query::select().column(Asterisk).from(Old::Table).to_owned();
        for row in db.query_all(backend.build(&select)).await? {
            let name = row.try_get::<String>("", "iface_name")?;
            let enable = row.try_get::<bool>("", "enable")?;
            let time = row.try_get::<f64>("", "update_at")?;
            let lan = names.iter().find(|(_, n)| **n == name).map(|(id, _)| *id);
            let routes = row.try_get::<Option<Json>>("", "static_routes")?.unwrap_or_default();
            let mut ids = vec![];
            if !Json::is_null(&routes) {
                for route in routes
                    .as_array()
                    .ok_or_else(|| DbErr::Custom(format!("invalid route array on {name}")))?
                {
                    let (hop, net, prefix) = parse(route)?;
                    let id = Uuid::new_v4();
                    ids.push(id);
                    let insert = Query::insert()
                        .into_table(Route::Table)
                        .columns([
                            Route::Id,
                            Route::Enable,
                            Route::LanNetworkId,
                            Route::NextHop,
                            Route::Subnet,
                            Route::SubPrefix,
                            Route::UpdateAt,
                        ])
                        .values_panic([
                            id.into(),
                            enable.into(),
                            lan.into(),
                            hop.to_string().into(),
                            net.to_string().into(),
                            prefix.into(),
                            time.into(),
                        ])
                        .to_owned();
                    db.execute(backend.build(&insert)).await?;
                }
            }
            let insert = Query::insert()
                .into_table(Group::Table)
                .columns([Group::IfaceName, Group::Enable, Group::UpdateAt, Group::RouteIds])
                .values_panic([
                    name.into(),
                    enable.into(),
                    time.into(),
                    (!Json::is_null(&routes)).then(|| json!(ids)).into(),
                ])
                .to_owned();
            db.execute(backend.build(&insert)).await?;
        }
        manager.drop_table(Table::drop().table(Old::Table).to_owned()).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let backend = db.get_database_backend();
        let names = bindings(db).await?;
        let mut groups = BTreeMap::new();
        let mut origin = BTreeMap::new();
        let select = Query::select().column(Asterisk).from(Group::Table).to_owned();
        for row in db.query_all(backend.build(&select)).await? {
            let name = row.try_get::<String>("", "iface_name")?;
            let ids = row.try_get::<Option<Json>>("", "route_ids")?;
            if let Some(ids) = &ids {
                let ids: Vec<Uuid> = serde_json::from_value(ids.clone())
                    .map_err(|e| DbErr::Custom(e.to_string()))?;
                for (i, id) in ids.into_iter().enumerate() {
                    origin.insert(id, (name.clone(), i));
                }
            }
            groups.insert(
                name,
                (
                    row.try_get::<bool>("", "enable")?,
                    row.try_get::<f64>("", "update_at")?,
                    ids.is_some(),
                    Vec::new(),
                ),
            );
        }
        let select = Query::select().column(Asterisk).from(Route::Table).to_owned();
        for row in db.query_all(backend.build(&select)).await? {
            let id = row.try_get::<Uuid>("", "id")?;
            let old = origin.get(&id);
            let name = match row.try_get::<Option<Uuid>>("", "lan_network_id")? {
                Some(lan) => names.get(&lan),
                None => old.map(|v| &v.0),
            }
            .ok_or_else(|| DbErr::Custom(format!("cannot downgrade unassigned route {id}")))?;
            let enabled = row.try_get::<bool>("", "enable")?;
            let updated = row.try_get::<f64>("", "update_at")?;
            let (enable, time, has_array, routes) =
                groups.entry(name.clone()).or_insert((enabled, updated, true, vec![]));
            if !routes.is_empty() && enabled != *enable {
                return Err(DbErr::Custom(format!("mixed route enable flags on {name}")));
            }
            *enable = enabled;
            *time = time.max(updated);
            *has_array = true;
            routes.push((
                old.map_or(usize::MAX, |v| v.1),
                json!({
                    "next_hop":row.try_get::<String>("","next_hop")?,
                    "subnet":row.try_get::<String>("","subnet")?,
                    "sub_prefix":row.try_get::<u8>("","sub_prefix")?,
                }),
            ));
        }
        manager
            .create_table(
                Table::create()
                    .table(Old::Table)
                    .col(ColumnDef::new(Old::IfaceName).string().not_null().primary_key())
                    .col(ColumnDef::new(Old::Enable).boolean().not_null())
                    .col(ColumnDef::new(Old::UpdateAt).double().not_null().default(0.0))
                    .col(ColumnDef::new(Old::StaticRoutes).json().null())
                    .to_owned(),
            )
            .await?;
        for (name, (enable, time, has_array, mut routes)) in groups {
            routes.sort_by_key(|v| v.0);
            let routes = has_array.then(|| Json::Array(routes.into_iter().map(|v| v.1).collect()));
            let insert = Query::insert()
                .into_table(Old::Table)
                .columns([Old::IfaceName, Old::Enable, Old::UpdateAt, Old::StaticRoutes])
                .values_panic([name.into(), enable.into(), time.into(), routes.into()])
                .to_owned();
            db.execute(backend.build(&insert)).await?;
        }
        manager.drop_table(Table::drop().table(Group::Table).to_owned()).await?;
        manager.drop_table(Table::drop().table(Route::Table).to_owned()).await
    }
}
