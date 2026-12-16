//! Local upgrade bookkeeping only. All desired VLANs, membership and service
//! bindings continue to come from the new configuration.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use landscape_common::database::error::DbError;
use sea_orm::entity::prelude::*;

use super::{entity as network, repository::LanNetworkRepository};
use crate::{dhcp_v4_server::entity as dhcp, repository::decode_json};

#[derive(Default)]
pub struct LanHandover {
    pub bridges: BTreeMap<String, BTreeSet<String>>,
    pub gateways: BTreeMap<String, (u16, Ipv4Addr, u8)>,
}

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "lan_switch_handover")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub lan_network_id: Uuid,
    pub iface_name: String,
    pub bridge_ports: Option<crate::DBJson>,
}
#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}
impl ActiveModelBehavior for ActiveModel {}

pub(crate) async fn clear(db: &impl ConnectionTrait) -> Result<(), DbError> {
    Entity::delete_many().exec(db).await.map_err(DbError::database)?;
    Ok(())
}

impl LanNetworkRepository {
    pub async fn pending_handover(&self) -> Result<Option<LanHandover>, DbError> {
        let records = Entity::find().all(&self.db).await.map_err(DbError::database)?;
        if records.is_empty() {
            return Ok(None);
        }
        let mut pending = LanHandover::default();
        for row in records {
            let id = row.lan_network_id;
            let Some(lan) =
                network::Entity::find_by_id(id).one(&self.db).await.map_err(DbError::database)?
            else {
                continue;
            };
            if let Some(ports) = row.bridge_ports {
                pending.bridges.insert(row.iface_name.clone(), decode_json(ports, "bridge_ports")?);
            }
            if let Some(dhcp) =
                dhcp::Entity::find_by_id(id).one(&self.db).await.map_err(DbError::database)?
                && dhcp.enable
            {
                let ip = dhcp.server_ip_addr.parse().map_err(DbError::database)?;
                pending.gateways.insert(row.iface_name, (lan.vid, ip, dhcp.network_mask));
            }
        }
        Ok(Some(pending))
    }

    pub async fn complete_handover(&self) -> Result<(), DbError> {
        clear(&self.db).await
    }
}
