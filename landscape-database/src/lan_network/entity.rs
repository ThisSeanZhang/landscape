use landscape_common::database::error::DbError;
use landscape_common::domain::lan::network::LanNetworkConfig;
use sea_orm::{ActiveValue::Set, entity::prelude::*};

use crate::repository::{TryFromModel, UpdateActiveModel, decode_json_str};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "lan_networks")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    pub vid: u16,
    pub pcp: u8,
    pub mac: Option<String>,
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
            vid: row.vid,
            pcp: row.pcp,
            mac: row.mac.map(|mac| decode_json_str(mac, "mac")).transpose()?,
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
        active.vid = Set(self.vid);
        active.pcp = Set(self.pcp);
        active.mac = Set(self.mac.map(|mac| mac.to_string()));
        active.update_at = Set(self.update_at);
    }
}
