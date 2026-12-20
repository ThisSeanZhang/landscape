use std::collections::{BTreeMap, BTreeSet};

use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, FromQueryResult},
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Member, Network};
use crate::tables::{
    container::ContainerNetworks, iface::NetIfaceConfigs as Iface,
    route::RouteWanServiceConfigs as WanRoute, wan_link::WanLinks,
};

#[derive(FromQueryResult)]
struct LegacyIface {
    name: String,
    create_dev_type: Value,
    controller_name: Option<String>,
    zone_type: String,
    update_at: f64,
    enable_in_boot: bool,
    wifi_mode: String,
    xps_rps: Option<Value>,
}

impl LegacyIface {
    fn kind(&self) -> Option<&str> {
        self.create_dev_type["t"].as_str()
    }

    fn excluded(&self, reserved: &BTreeSet<String>) -> bool {
        // Docker's generated bridge names have the first 12 hex digits of its network ID.
        let docker = self.name == "docker0"
            || self
                .name
                .strip_prefix("br-")
                .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        !matches!(self.zone_type.as_str(), "lan" | "undefined")
            || reserved.contains(&self.name)
            || self.name.starts_with("br-ld")
            || docker
    }
}

pub(super) struct PlannedNetwork {
    root: LegacyIface,
    members: Vec<LegacyIface>,
    routing: bool,
}

pub(super) async fn plan(manager: &SchemaManager<'_>) -> Result<Vec<PlannedNetwork>, DbErr> {
    let db = manager.get_connection();
    let backend = db.get_database_backend();
    let mut reserved = BTreeSet::<String>::new();
    for query in [
        Query::select().column(WanLinks::AttachIfaceName).from(WanLinks::Table).to_owned(),
        Query::select().column(WanRoute::IfaceName).from(WanRoute::Table).to_owned(),
        Query::select()
            .column(ContainerNetworks::BridgeName)
            .from(ContainerNetworks::Table)
            .to_owned(),
    ] {
        for row in db.query_all(backend.build(&query)).await? {
            reserved.insert(row.try_get_by_index(0)?);
        }
    }
    let mut routing = BTreeMap::<String, bool>::new();
    for table in
        ["dhcp_v4_server_configs", "lan_ipv6_service_configs_v2", "route_lan_service_configs"]
    {
        let query = Query::select()
            .columns([Alias::new("iface_name"), Alias::new("enable")])
            .from(Alias::new(table))
            .to_owned();
        for row in db.query_all(backend.build(&query)).await? {
            let name = row.try_get_by_index(0)?;
            let enabled: bool = row.try_get_by_index(1)?;
            // The last table contains explicit overrides, including opt-outs.
            if enabled || table == "route_lan_service_configs" {
                routing.insert(name, enabled);
            }
        }
    }
    let query = Query::select()
        .column(Asterisk)
        .from(Iface::Table)
        .order_by(Iface::Name, Order::Asc)
        .to_owned();
    let mut roots = Vec::new();
    let mut children = BTreeMap::<String, Vec<LegacyIface>>::new();
    for iface in LegacyIface::find_by_statement(backend.build(&query)).all(db).await? {
        if let Some(parent) = &iface.controller_name {
            children.entry(parent.clone()).or_default().push(iface);
        } else if iface.zone_type == "lan" && !iface.excluded(&reserved) {
            roots.push(iface);
        }
    }
    let mut networks = Vec::new();
    for root in roots {
        let members = match root.kind() {
            Some("bridge") => children.remove(&root.name).unwrap_or_default(),
            Some("vlan" | "no_need_to_create") => Vec::new(),
            _ => return Err(DbErr::Custom(format!("unknown LAN interface type on {}", root.name))),
        };
        for m in &members {
            if m.excluded(&reserved) || !matches!(m.kind(), Some("vlan" | "no_need_to_create")) {
                return Err(DbErr::Custom(format!(
                    "unsupported LAN member {} on {}",
                    m.name, root.name
                )));
            }
        }
        let routing = routing.remove(&root.name).unwrap_or(false);
        networks.push(PlannedNetwork { root, members, routing });
    }
    Ok(networks)
}

// The original UUID/name pair authorizes adopting an existing bridge at upgrade.
// Settings are only read on downgrade. Live membership comes from lan_network_members.
#[derive(DeriveIden)]
enum LegacyBridges {
    #[sea_orm(iden = "lan_legacy_bridges")]
    Table,
    Id,
    IfaceName,
    Settings,
}

pub(super) async fn write(
    manager: &SchemaManager<'_>,
    networks: Vec<PlannedNetwork>,
) -> Result<(), DbErr> {
    use LegacyBridges as Old;
    manager
        .create_table(
            Table::create()
                .table(Old::Table)
                .col(ColumnDef::new(Old::Id).uuid().not_null().primary_key())
                .col(ColumnDef::new(Old::IfaceName).string().not_null())
                .col(ColumnDef::new(Old::Settings).json().not_null())
                .to_owned(),
        )
        .await?;
    let db = manager.get_connection();
    let backend = db.get_database_backend();
    for PlannedNetwork { root, members, routing } in networks {
        let id = Uuid::new_v4();
        let bridge = root.kind() == Some("bridge");
        let insert = Query::insert()
            .into_table(Network::Table)
            .columns([
                Network::Id,
                Network::Name,
                Network::Mode,
                Network::IfaceName,
                Network::CreateBridge,
                Network::EnableRouting,
                Network::UpdateAt,
            ])
            .values_panic([
                id.into(),
                root.name.clone().into(),
                "interface".into(),
                root.name.clone().into(),
                bridge.into(),
                routing.into(),
                root.update_at.into(),
            ])
            .to_owned();
        db.execute(backend.build(&insert)).await?;
        if !bridge {
            continue;
        }
        // Older releases attached unassigned ports to the bridge. Preserve their
        // original zones for downgrade before moving membership to the LAN tables.
        let zones: BTreeMap<_, _> = members.iter().map(|m| (&m.name, &m.zone_type)).collect();
        let settings = json!({
            "kind": root.create_dev_type, "boot": root.enable_in_boot,
            "wifi": root.wifi_mode, "cpu": root.xps_rps, "zones": zones,
        });
        let remember = Query::insert()
            .into_table(Old::Table)
            .columns([Old::Id, Old::IfaceName, Old::Settings])
            .values_panic([id.into(), root.name.clone().into(), settings.into()])
            .to_owned();
        db.execute(backend.build(&remember)).await?;
        for member in members {
            let insert = Query::insert()
                .into_table(Member::Table)
                .columns([
                    Member::LanNetworkId,
                    Member::IfaceName,
                    Member::Tagged,
                    Member::UpdateAt,
                ])
                .values_panic([
                    id.into(),
                    member.name.clone().into(),
                    false.into(),
                    member.update_at.into(),
                ])
                .to_owned();
            db.execute(backend.build(&insert)).await?;
            let release = Query::update()
                .table(Iface::Table)
                .value(Iface::ControllerName, Option::<String>::None)
                .value(Iface::ZoneType, "lan")
                .and_where(Expr::col(Iface::Name).eq(member.name))
                .to_owned();
            db.execute(backend.build(&release)).await?;
        }
        let delete = Query::delete()
            .from_table(Iface::Table)
            .and_where(Expr::col(Iface::Name).eq(root.name))
            .to_owned();
        db.execute(backend.build(&delete)).await?;
    }
    Ok(())
}

pub(super) async fn restore(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    use LegacyBridges as Old;
    let db = manager.get_connection();
    let backend = db.get_database_backend();
    let query = Query::select()
        .columns([
            (Network::Table, Network::Id),
            (Network::Table, Network::IfaceName),
            (Network::Table, Network::UpdateAt),
        ])
        .column((Old::Table, Old::Settings))
        .from(Network::Table)
        .left_join(
            Old::Table,
            Expr::col((Old::Table, Old::Id)).equals((Network::Table, Network::Id)),
        )
        .and_where(Expr::col(Network::CreateBridge).eq(true))
        .to_owned();
    for row in db.query_all(backend.build(&query)).await? {
        let id: Uuid = row.try_get_by_index(0)?;
        let name: String = row.try_get_by_index(1)?;
        let time: f64 = row.try_get_by_index(2)?;
        let s = row.try_get_by_index::<Option<Value>>(3)?.unwrap_or_default();
        let insert = Query::insert()
            .into_table(Iface::Table)
            .columns([
                Iface::Name,
                Iface::CreateDevType,
                Iface::ZoneType,
                Iface::EnableInBoot,
                Iface::WifiMode,
                Iface::XpsRps,
                Iface::UpdateAt,
            ])
            .values_panic([
                name.clone().into(),
                s.get("kind").cloned().unwrap_or_else(|| json!({"t":"bridge"})).into(),
                "lan".into(),
                s["boot"].as_bool().unwrap_or(true).into(),
                s["wifi"].as_str().unwrap_or("undefined").into(),
                s.get("cpu").filter(|v| !v.is_null()).cloned().into(),
                time.into(),
            ])
            .to_owned();
        db.execute(backend.build(&insert)).await?;
        let members = Query::select()
            .column(Member::IfaceName)
            .from(Member::Table)
            .and_where(Expr::col(Member::LanNetworkId).eq(id))
            .to_owned();
        for member in db.query_all(backend.build(&members)).await? {
            let child: String = member.try_get_by_index(0)?;
            let mut update = Query::update();
            update.table(Iface::Table).value(Iface::ControllerName, name.clone());
            if let Some(zone) = s["zones"][&child].as_str() {
                update.value(Iface::ZoneType, zone);
            }
            update.and_where(Expr::col(Iface::Name).eq(child));
            db.execute(backend.build(&update)).await?;
        }
    }
    manager.drop_table(Table::drop().table(Old::Table).to_owned()).await
}
