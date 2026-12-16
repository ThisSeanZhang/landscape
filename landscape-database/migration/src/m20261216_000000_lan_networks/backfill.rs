use std::collections::{BTreeMap, BTreeSet};

use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, FromQueryResult},
};
use serde_json::Value;
use uuid::Uuid;

use super::{Member, Network, bindings};
use crate::tables::{
    container::ContainerNetworks, iface::NetIfaceConfigs as Iface, wan_link::WanLinks,
};

#[derive(FromQueryResult)]
struct LegacyIface {
    name: String,
    create_dev_type: Value,
    controller_name: Option<String>,
    zone_type: String,
    update_at: f64,
}

impl LegacyIface {
    fn kind(&self) -> Option<&str> {
        self.create_dev_type["t"].as_str()
    }

    fn excluded(&self, reserved: &BTreeSet<String>) -> bool {
        !matches!(self.zone_type.as_str(), "lan" | "undefined")
            || reserved.contains(&self.name)
            || self.name.starts_with("br-ld")
    }
}

pub(super) struct PlannedNetwork {
    name: String,
    vid: u16,
    ports: Vec<(String, f64)>,
    update_at: f64,
}

fn wire_vid(value: &Value) -> Option<u16> {
    value.as_u64().filter(|n| (1..=4094).contains(n)).map(|n| n as u16)
}

pub(super) async fn plan(manager: &SchemaManager<'_>) -> Result<Vec<PlannedNetwork>, DbErr> {
    let query = Query::select()
        .columns([
            Iface::Name,
            Iface::CreateDevType,
            Iface::ControllerName,
            Iface::ZoneType,
            Iface::UpdateAt,
        ])
        .from(Iface::Table)
        .to_owned();
    let ifaces: BTreeMap<_, _> =
        LegacyIface::find_by_statement(manager.get_database_backend().build(&query))
            .all(manager.get_connection())
            .await?
            .into_iter()
            .map(|i| (i.name.clone(), i))
            .collect();
    let db = manager.get_connection();
    let backend = manager.get_database_backend();
    let mut reserved = BTreeSet::<String>::new();
    let mut wire = BTreeSet::new();
    let wan = Query::select()
        .columns([WanLinks::AttachIfaceName, WanLinks::Vlan])
        .from(WanLinks::Table)
        .to_owned();
    for row in db.query_all(backend.build(&wan)).await? {
        reserved.insert(row.try_get_by_index(0)?);
        let vlan: Value = row.try_get_by_index(1)?;
        for key in ["vid", "s_vid", "c_vid"] {
            wire.extend(wire_vid(&vlan[key]));
        }
    }
    let bridges = Query::select()
        .column(ContainerNetworks::BridgeName)
        .from(ContainerNetworks::Table)
        .to_owned();
    for row in db.query_all(backend.build(&bridges)).await? {
        reserved.insert(row.try_get_by_index(0)?);
    }

    // Every independent LAN interface represents a network, including ports
    // without services. Bridge members are never independent roots.
    let mut roots = Vec::new();
    let mut children: BTreeMap<&str, Vec<&LegacyIface>> = BTreeMap::new();
    for iface in ifaces.values() {
        // Count VLANs even on non-LAN ports and enslaved devices.
        if iface.kind() == Some("vlan") {
            wire.extend(wire_vid(&iface.create_dev_type["vlan_id"]));
        }
        if let Some(controller) = iface.controller_name.as_deref() {
            children.entry(controller).or_default().push(iface);
        } else if iface.zone_type == "lan" && !iface.excluded(&reserved) {
            roots.push(iface);
        }
    }
    // BTreeMap iteration provides the name tie-breaker for this stable sort.
    roots.sort_by_key(|r| (r.kind() != Some("bridge"), r.name != "br_lan"));

    // Internal VIDs are local to the switch. Linux VLAN devices retain
    // their wire tags, even when different parents use the same wire VID.
    let mut networks = Vec::with_capacity(roots.len());
    let mut free = (1..=4094).filter(|vid| !wire.contains(vid));
    for root in roots {
        let vid = free
            .next()
            .ok_or_else(|| DbErr::Custom(format!("no free VID for LAN {}", root.name)))?;
        let members = if root.kind() == Some("bridge") {
            children.remove(root.name.as_str()).unwrap_or_default()
        } else {
            vec![root]
        };
        let mut ports = Vec::with_capacity(members.len());
        let mut update_at = root.update_at;
        for member in members {
            if member.excluded(&reserved)
                || !matches!(member.kind(), Some("no_need_to_create" | "vlan"))
            {
                return Err(DbErr::Custom(format!(
                    "unsupported LAN member {} on {}",
                    member.name, root.name
                )));
            }
            // Keep the device itself. Its parent is not a member by implication.
            update_at = update_at.max(member.update_at);
            ports.push((member.name.clone(), member.update_at));
        }
        networks.push(PlannedNetwork { name: root.name.clone(), vid, ports, update_at });
    }
    Ok(networks)
}

pub(super) async fn write(
    manager: &SchemaManager<'_>,
    networks: Vec<PlannedNetwork>,
) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let backend = manager.get_database_backend();
    for network in networks {
        let id = Uuid::new_v4();
        let insert = Query::insert()
            .into_table(Network::Table)
            .columns([Network::Id, Network::Name, Network::Vid, Network::UpdateAt])
            .values_panic([
                id.into(),
                network.name.clone().into(),
                network.vid.into(),
                network.update_at.into(),
            ])
            .to_owned();
        db.execute(backend.build(&insert)).await?;
        for (name, update_at) in network.ports {
            let insert = Query::insert()
                .into_table(Member::Table)
                .columns([
                    Member::LanNetworkId,
                    Member::IfaceName,
                    Member::Tagged,
                    Member::UpdateAt,
                ])
                .values_panic([id.into(), name.into(), false.into(), update_at.into()])
                .to_owned();
            db.execute(backend.build(&insert)).await?;
        }
        // Match the original logical interface exactly. A NULL binding is
        // unassigned. A stale service name is retained for manual reassignment.
        for table in bindings() {
            let update = Query::update()
                .table(Alias::new(table))
                .value(Member::LanNetworkId, id)
                .and_where(Expr::col(Member::IfaceName).eq(&network.name))
                .to_owned();
            db.execute(backend.build(&update)).await?;
        }
    }
    Ok(())
}
