use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::{LanNetworkConfig, LanNetworkMode, LanNetworkSource};
use sea_orm::{ActiveValue::Set, entity::prelude::*};

use crate::repository::{TryFromModel, UpdateActiveModel, decode_json_str};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "lan_networks")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    pub mode: String,
    pub iface_name: Option<String>,
    pub create_bridge: bool,
    pub enable_routing: bool,
    pub vid: Option<u16>,
    pub pcp: Option<u8>,
    pub mac: Option<String>,
    pub source: String,
    pub update_at: f64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl TryFromModel<Model> for LanNetworkConfig {
    fn try_from_model(row: Model) -> Result<Self, DbError> {
        Ok(Self {
            id: row.id,
            name: row.name,
            enable_routing: row.enable_routing,
            mode: match (row.mode.as_str(), row.iface_name, row.vid, row.pcp) {
                ("interface", Some(iface_name), None, None) => {
                    LanNetworkMode::Interface { iface_name, create_bridge: row.create_bridge }
                }
                ("vlan_filtering", None, Some(vid), Some(pcp)) => {
                    LanNetworkMode::VlanFiltering { vid, pcp }
                }
                _ => return Err(DbError::database_msg("invalid LAN mode")),
            },
            mac: row.mac.map(|mac| decode_json_str(mac, "mac")).transpose()?,
            source: match row.source.as_str() {
                "manual" => LanNetworkSource::Manual,
                "container" => LanNetworkSource::Container,
                _ => return Err(DbError::database_msg("invalid LAN source")),
            },
            update_at: row.update_at,
        })
    }
}

impl From<LanNetworkConfig> for ActiveModel {
    fn from(config: LanNetworkConfig) -> Self {
        let mut active = Self { id: Set(config.id), ..Default::default() };
        config.update(&mut active);
        active
    }
}

impl UpdateActiveModel<ActiveModel> for LanNetworkConfig {
    fn update(self, active: &mut ActiveModel) {
        active.name = Set(self.name);
        let (mode, iface, bridge, vid, pcp) = match self.mode {
            LanNetworkMode::Interface { iface_name, create_bridge } => {
                ("interface", Some(iface_name), create_bridge, None, None)
            }
            LanNetworkMode::VlanFiltering { vid, pcp } => {
                ("vlan_filtering", None, false, Some(vid), Some(pcp))
            }
        };
        active.mode = Set(mode.into());
        active.iface_name = Set(iface);
        active.create_bridge = Set(bridge);
        active.enable_routing = Set(self.enable_routing);
        active.vid = Set(vid);
        active.pcp = Set(pcp);
        active.mac = Set(self.mac.map(|mac| mac.to_string()));
        active.source = Set(match self.source {
            LanNetworkSource::Manual => "manual".into(),
            LanNetworkSource::Container => "container".into(),
        });
        active.update_at = Set(self.update_at);
    }
}
